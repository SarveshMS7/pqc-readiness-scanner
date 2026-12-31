"""Offline cryptographic inventory. Never imports or executes the target."""
import ast
from collections import Counter
from datetime import datetime, timezone

import os
from pathlib import Path
import re
import uuid

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
from cryptography.hazmat.primitives import hashes

EXCLUDE = {'.git', '.venv', 'venv', 'node_modules', '__pycache__', 'dist', 'build', '.tox', '.next'}
CERTS = {'.pem', '.crt', '.cer', '.der'}
SOURCE = {'.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py'}
LIMIT = 1024 * 1024
TOKEN = re.compile(r'(?<![\w-])(?:RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256|384|512)|HS(?:256|384|512)|EdDSA|Ed25519|Ed448|RSA(?:-SHA(?:256|384|512))?|ECDSA|ECDH|X25519|X448|DH|DSA|AES(?:-?(?:128|192|256))?(?:-GCM)?|SHA-?(?:256|384|512)|ML-?KEM(?:-?\d+)?|ML-?DSA(?:-?\d+)?|SLH-?DSA(?:-[\w-]+)?)(?![\w-])', re.I)
SIGN = 'Check verifier and trust-store support for ML-DSA or SLH-DSA. Test signature sizes and plan a staged key rotation.'
KEM = 'Check peer support for a standardized hybrid key exchange using ML-KEM. Test interoperability, latency and rollback before rollout.'
UNKNOWN = 'Trace the key to its use. For signatures evaluate ML-DSA. For key establishment assess protocol support for ML-KEM.'
RETAIN = 'Record parameters and key management. No automatic public-key migration applies to this primitive.'
CHECK = 'Verify the active implementation, parameters, protocol support and interoperability. A reference alone does not establish readiness.'


def classify(name):
    n = name.upper().replace('-', '')
    if n.startswith(('MLKEM', 'MLDSA', 'SLHDSA')):
        return 'PQC', CHECK
    if n.startswith(('AES', 'SHA', 'HS', 'HMAC')):
        return 'Symmetric / hash', RETAIN
    if n in ('DH', 'ECDH', 'X25519', 'X448'):
        return 'Classical', KEM
    if n in ('RSA', 'EC'):
        return 'Classical', UNKNOWN
    if n.startswith(('RS', 'PS', 'ES', 'ED', 'DSA', 'ECDSA')):
        return 'Classical', SIGN
    return 'Unknown', CHECK


def source_hits(code, python):
    if python:
        tree = ast.parse(code)
        calls = {'generate_private_key': {'rsa':'RSA', 'ec':'EC', 'ed25519':'Ed25519', 'dsa':'DSA'},
                 'generate': {'X25519PrivateKey':'X25519', 'Ed25519PrivateKey':'Ed25519'}}
        names = {'AESGCM':'AES-GCM', 'AES':'AES', 'ECDSA':'ECDSA', 'ECDH':'ECDH',
                 'sha256':'SHA-256', 'SHA256':'SHA-256', 'sha512':'SHA-512'}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            path = ast.unparse(node.func).split('.')
            fn = path[-1]
            if len(path)>1 and path[-2]=='jwt' and fn in ('encode','decode'):
                yield node.lineno, 'JWT operation', 'API call'
            if fn in names:
                yield node.lineno, names[fn], 'Call pattern'
            if len(path)>1 and path[-2] in calls.get(fn, {}):
                yield node.lineno, calls[fn][path[-2]], 'Call pattern'
            for kw in node.keywords:
                if kw.arg in ('algorithm', 'algorithms', 'alg', 'curve', 'cipher'):
                    for value in ast.walk(kw.value):
                        if isinstance(value, ast.Constant) and isinstance(value.value, str):
                            for token in TOKEN.findall(value.value):
                                yield value.lineno, token.upper(), 'Argument'
            if fn in ('new', 'generate_key_pair', 'generate_keypair', 'create'):
                for arg in node.args[:1]:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        for token in TOKEN.findall(arg.value):
                            yield arg.lineno, token.upper(), 'Argument'
        return
    for number, line in enumerate(code.splitlines(), 1):
        if line.strip().startswith(('//', '/*', '*')):
            continue
        if re.search(r'\bjwt\.(sign|verify)\s*\(', line):
            yield number, 'JWT operation', 'API call'
        if re.search(r'\b(?:algorithms?|alg|createSign|createVerify|createHash|createCipheriv|createDecipheriv|generateKeyPair(?:Sync)?|namedCurve|createECDH|cipher|subtle|name)\b', line):
            for token in TOKEN.findall(line):
                yield number, token.upper(), 'Line pattern'


def cert_hits(raw, now):
    certs = (x509.load_pem_x509_certificates(raw) if b'-----BEGIN CERTIFICATE-----' in raw
             else [x509.load_der_x509_certificate(raw)])
    for cert in certs:
        key = cert.public_key()
        types = {rsa.RSAPublicKey:'RSA', ec.EllipticCurvePublicKey:'EC', ed25519.Ed25519PublicKey:'Ed25519',
                 ed448.Ed448PublicKey:'Ed448', dsa.DSAPublicKey:'DSA'}
        name = next((v for k,v in types.items() if isinstance(key,k)), 'Unknown key')
        oid = cert.signature_algorithm_oid.dotted_string
        sig = ('RSA signature' if oid.startswith('1.2.840.113549.1.1.') else
               'ECDSA' if oid.startswith('1.2.840.10045.4.') else
               {'1.3.101.112':'Ed25519','1.3.101.113':'Ed448'}.get(oid,'Unknown signature'))
        info = dict(fingerprint=cert.fingerprint(hashes.SHA256()).hex(), expires=cert.not_valid_after_utc.isoformat(),
                    validity='Expired' if now > cert.not_valid_after_utc else
                    'Not yet valid' if now < cert.not_valid_before_utc else 'Within dates',
                    key_bits=getattr(key,'key_size',None), signature_oid=oid)
        yield name, 'Certificate key', info
        yield sig, 'Issuer signature', info


def scan(root):
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError('Choose a readable repository directory')
    now = datetime.now(timezone.utc)
    findings, skipped = [], []
    count = total = 0

    def warn(path, reason):
        skipped.append(dict(file=str(path), reason=reason))

    def add(algorithm, evidence, line=None, details=None):
        family, action = classify(algorithm)
        if evidence in ('Dependency','API call'):
            family = 'Dependency' if evidence=='Dependency' else 'JWT'
            action = 'Trace signing and verification settings to the actual algorithm and key type. Do not infer them from the library name.' if family=='JWT' or algorithm in ('jsonwebtoken','pyjwt','jose') else 'Check the library configuration and call sites to identify algorithms in use.'
        status = 'Review' if not details or family == 'Unknown' else 'Plan migration' if family == 'Classical' else 'Document'
        if details and details['validity'] != 'Within dates':
            action = 'Check deployment and certificate renewal first. ' + action
            status = 'Check dates'
        findings.append(dict(file=relative, line=line, algorithm=algorithm, evidence=evidence,
                             family=family, status=status, action=action, certificate=details))

    for base, dirs, files in os.walk(root, onerror=lambda e: warn('.', 'Unreadable directory')):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE and not (Path(base)/d).is_symlink())
        for f in sorted(files):
            path = Path(base)/f
            ext = path.suffix.lower()
            relative = path.relative_to(root).as_posix()
            if ext not in SOURCE | CERTS and f not in ('package.json','requirements.txt','pyproject.toml'):
                continue
            if count >= 5000 or total >= 64*LIMIT or len(findings) >= 10000:
                warn('.', 'Scan limit reached. Remaining files omitted.')
                break
            try:
                if path.is_symlink() or not path.is_file():
                    warn(relative,'Non-regular file or link')
                    continue
                with path.open('rb') as stream:
                    raw = stream.read(LIMIT+1)
                total += len(raw)
                if len(raw) > LIMIT:
                    warn(relative,'Exceeds 1 MiB')
                    continue
                if ext in CERTS:
                    for name, evidence, info in cert_hits(raw, now):
                        add(name,evidence,details=info)
                elif ext in SOURCE:
                    hits = sorted(set(source_hits(raw.decode('utf-8-sig'), ext=='.py')))
                    for line, name, evidence in hits:
                        add(name,evidence,line)
                else:
                    for number, line in enumerate(raw.decode().splitlines(),1):
                        for dep in re.findall(r'(?<![\w-])(?:jsonwebtoken|jose|pyjwt|cryptography|pycryptodome|node-forge|liboqs|openssl)(?![\w-])',line,re.I):
                            add(dep.lower(),'Dependency',number)
                count += 1
            except Exception as exc:
                warn(relative,type(exc).__name__)
        else:
            continue
        break
    return dict(project=root.name, created=now.isoformat(), files=count, skipped=skipped,
                summary=dict(Counter(x['status'] for x in findings)), findings=findings)


def cbom(report):
    components = []
    for i, item in enumerate(report['findings']):
        if item['evidence'] in ('Dependency', 'API call'):
            continue
        properties = [{'name':'pqc:'+key, 'value':str(item[key])}
                      for key in ('file','line','evidence','family','status','action') if item[key] is not None]
        for key,value in (item['certificate'] or {}).items():
            if value is not None:
                properties.append({'name':'pqc:'+key,'value':str(value)})
        components.append({'type':'cryptographic-asset','bom-ref':f'asset-{i}', 'name':item['algorithm'],
                           'cryptoProperties':{'assetType':'algorithm'},'properties':properties})
    return {'bomFormat':'CycloneDX','specVersion':'1.6','version':1,
            'serialNumber':uuid.uuid4().urn,'metadata':{'timestamp':report['created']},'components':components}
