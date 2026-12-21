"""Контроль источников, границ приложения и изменений состава."""
import hashlib, json, re, sys, tempfile, subprocess, os
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit
from verify_sbom import norm

def read(p):
    return json.loads(Path(p).read_text(encoding="utf-8-sig"))

def save(p, data):
    Path(p).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

def digest(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def require(condition, msg):
    if not condition:
        raise ValueError(msg)

def enrich(bom, report):
    sources = {}
    for item in report["install"]:
        md, info = item["metadata"], item["download_info"]
        key = norm(md["name"]), md["version"]
        u = urlsplit(info["url"])
        sha = info["archive_info"]["hashes"]["sha256"]
        require(u.scheme=="https" and u.netloc=="files.pythonhosted.org" and u.path.endswith(".whl")
                and not u.query and not u.fragment and re.fullmatch("[a-f0-9]{64}",sha), "Недопустимый источник или SHA-256")
        require(key not in sources, "Повтор пакета")
        sources[key] = dict(source=u.geturl(), sha256=sha, direct=item["requested"])
    result = {}
    for c in bom["components"]:
        name, v = norm(c["name"]),c["version"]
        require((name,v) in sources and name not in result, "Нет однозначного источника: "+name)
        record = sources[name,v]
        result[name] = dict(version=v, **record)
        c["externalReferences"] = [x for x in c.get("externalReferences",[]) if x["type"]!="distribution"] + [
            dict(type="distribution",url=record["source"],hashes=[dict(alg="SHA-256",content=record["sha256"])])]
    require(len(result)==len(sources)>0,"Несовпадение состава")
    return result

def surface():
    from main import create_app
    from importlib.metadata import distributions
    from pip._vendor.packaging.requirements import Requirement
    from test_app import RegisterTests
    import unittest
    hits=set()
    endpoints={}
    with tempfile.TemporaryDirectory() as folder:
        app=create_app(dict(TESTING=True,DATABASE=str(Path(folder)/"tmp.db")))
        routes=sorted(f"{m} {r.rule}" for r in app.url_map.iter_rules() for m in r.methods-{"HEAD","OPTIONS"})
        from flask import request, request_finished
        def count(sender,response,**kw):
            if request.url_rule and response.status_code<400:
                key=request.method+" "+request.url_rule.rule
                hits.add(key)
                endpoint=request.url_rule.endpoint
                endpoints[key]=dict(handler=endpoint,status=response.status_code,
                   services=["Flask","Werkzeug"]+(["Jinja2"] if endpoint in ("index","component") else [])+
                   (["SQLite"] if endpoint!="static" else []),
                   input="form" if request.method=="POST" else "path/query")
        with request_finished.connected_to(count):
            run=unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(RegisterTests))
            require(run.wasSuccessful(),"Ошибка функционального теста")
            client=app.test_client()
            client.get("/health")
            client.get("/static/"+next(p for p in Path("static").rglob("*") if p.is_file()).relative_to("static").as_posix())
    require(set(routes)==hits,"Не проверены маршруты: "+str(set(routes)-hits))
    graph={}
    for d in distributions():
        req=[Requirement(r) for r in d.requires or []]
        graph[norm(d.name)]=sorted({norm(r.name) for r in req if not r.marker or r.marker.evaluate({"extra":""})})
    seen=set()
    def visit(k):
        if k not in seen:
            seen.add(k)
            for x in graph[k]: visit(x)
    visit("flask")
    return dict(endpoints=endpoints,routes=routes,checked=sorted(hits),graph=graph,framework=sorted(seen),
                runtime=sys.version, sqlite=__import__("sqlite3").sqlite_version)

def changes(old,new):
    return [dict(package=k,before=old.get(k),after=new.get(k)) for k in sorted(old.keys()|new.keys()) if old.get(k)!=new.get(k)]

def current_revision():
    result = subprocess.run(["git", "rev-parse", "--verify", "HEAD^{commit}"], capture_output=True, text=True, check=True)
    revision = result.stdout.strip().lower()
    require(bool(re.fullmatch(r"[0-9a-f]{40,64}", revision)), "Некорректная ревизия Git")
    return revision

def validate_revision(audit):
    recorded = audit.get("commit")
    current = current_revision()
    require(isinstance(recorded, str) and recorded.lower() == current, "Ревизия Git изменилась после анализа")
    ci_revision = os.getenv("GITHUB_SHA")
    require(not ci_revision or ci_revision.lower() == current, "Ревизия Git не соответствует GITHUB_SHA")

def build(v):
    root=Path("artifacts")
    bompath=root/f"sbom-{v}.json"
    bom=read(bompath)
    inventory=enrich(bom,read(".venv-sca/install.json"))
    scope=surface()
    require(set(scope["graph"])==set(inventory),"Граф не соответствует составу")
    versions={k:t["version"] for k,t in inventory.items()}
    old=read("baseline.json")
    diff=changes(old["versions"],versions)
    reason=Path("change-reason.txt").read_text(encoding="utf-8-sig").strip()
    require(reason or not diff,"Не задана причина изменения")
    save(bompath,bom)
    paths=[bompath,root/f"coverage-{v}.json",Path("requirements.txt"),Path("main.py"),Path("baseline.json"),Path("change-reason.txt"),Path("policy.yaml"),Path("policy-negative.yaml")]
    revision = current_revision()
    require(not os.getenv("GITHUB_SHA") or os.getenv("GITHUB_SHA").lower()==revision, "Ревизия Git не соответствует GITHUB_SHA")
    audit=dict(commit=revision,run=os.getenv("GITHUB_RUN_ID"),version=v,time=datetime.now(timezone.utc).isoformat(),sources=inventory,surface=scope,
               previous=old["version"],changes=diff,reason=reason,files={str(p):digest(p) for p in paths})
    save(root/f"audit-{v}.json",audit)
    print(f"Источники: {len(inventory)}. Маршруты: {len(scope['checked'])}. Изменения: {len(diff)}")

def check(v):
    a=read(f"artifacts/audit-{v}.json")
    validate_revision(a)
    require(a["version"]==v and a["files"] and all(digest(k)==val for k,val in a["files"].items()),"Данные изменились")
    s=a["surface"]
    require(s["checked"]==s["routes"] and s["routes"],"Нет покрытия")
    require(enrich(read(f"artifacts/sbom-{v}.json"),read(".venv-sca/install.json"))==a["sources"],"Источник изменился")

def finalize(v):
    check(v)
    audit=read(f"artifacts/audit-{v}.json")
    report=Path(f"artifacts/analysis-{v}.json")
    proof=read(str(report)+".proof.json")
    data=read(report)
    require(proof["version"]==v and proof["status"]=="COMPLETED" and proof["sha256"]==digest(report)
            and data["components"]==len(audit["sources"]),"Неверное подтверждение анализа или состав")
    audit.update(metrics=data, project=proof["project_uuid"],report_sha256=digest(report))
    save(f"artifacts/history-{v}.json",audit)

if __name__=="__main__":
    {"finalize":finalize,"build":build,"check":check}[sys.argv[1]](sys.argv[2])
