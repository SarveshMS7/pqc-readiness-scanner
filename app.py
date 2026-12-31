import argparse
from pathlib import Path
import json
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
import uvicorn
from scanner import scan, cbom


def render(report, bom, live=False):
    template = Path(__file__).with_name('dashboard.html').read_text(encoding='utf8')
    data = json.dumps([report, bom, live]).replace('<',r'\u003c')
    return template.replace('/*PAYLOAD*/',data)


def create_app(root):
    app = FastAPI(title='PQC readiness inventory')
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1','localhost','testserver'])

    @app.middleware('http')
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Frame-Options'] = 'DENY'
        return response

    @app.get('/',response_class=HTMLResponse)
    def dashboard():
        report = scan(root)
        return render(report, cbom(report), True)

    @app.get('/api/report')
    def report():
        return scan(root)

    @app.get('/api/cbom')
    def inventory():
        return cbom(scan(root))

    return app


def main():
    parser = argparse.ArgumentParser(description='Inspect a local project for cryptographic dependencies.')
    parser.add_argument('root', type=Path)
    parser.add_argument('--serve', action='store_true', help='Open a loopback dashboard server')
    parser.add_argument('--port',type=int,default=8000)
    parser.add_argument('--out', type=Path,default=Path('reports'))
    args = parser.parse_args()
    if not args.root.is_dir():
        parser.error('Provide a directory')
    if args.serve:
        uvicorn.run(create_app(args.root.resolve()),host='127.0.0.1',port=args.port)
        return
    result = scan(args.root)
    bom = cbom(result)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, value in [('report.json',result),('cbom.json',bom)]:
        (args.out/name).write_text(json.dumps(value,indent=2),encoding='utf8')
    (args.out/'index.html').write_text(render(result,bom),encoding='utf8')
    print(f"{result['files']} files analyzed, {len(result['skipped'])} warnings, {len(result['findings'])} observations")
    print(result['summary'], args.out.resolve())


if __name__=='__main__':
    main()
