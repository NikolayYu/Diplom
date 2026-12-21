import os
from control import read,save,require
from pathlib import Path
from datetime import datetime,timezone
import requests,sys

def compare(base,metrics):
    keys=("components","critical","high","medium","low","unassigned","inheritedRiskScore")
    require(all(type(metrics.get(k)) in (int,float) and metrics[k]>=0 for k in keys),"Неполные метрики")
    return {k:[base[k],metrics[k]] for k in keys if base[k]!=metrics[k]}

def run(url,v):
    base=read('baseline.json')
    uid=base["uuid"]
    def fetch(path):
        r=requests.get(url.rstrip('/')+'/api/v1/'+path,headers={"X-Api-Key":os.environ["DT_API_KEY"]},timeout=30)
        r.raise_for_status()
        return r.json()
    project=fetch('project/'+uid)
    require(project["name"]=="diplom-project" and project["version"]==base["version"],"Другая версия проекта")
    metrics=fetch("metrics/project/"+uid+"/current")
    diff=compare(base["metrics"],metrics)
    require(metrics["lastOccurrence"]>=project["lastVulnerabilityAnalysis"]>=project["lastBomImport"]>0,"Незавершённый анализ")
    save(f"artifacts/review-{v}.json",dict(checked=datetime.now(timezone.utc).isoformat(),
        previous=base["version"],uuid=uid,changes=diff,metrics=metrics,analysis=project["lastVulnerabilityAnalysis"]))
    print("Контроль предыдущей версии",base["version"],"изменений показателей:",len(diff))
    require(not diff,"Метрики изменились. Требуется пересмотр базовой записи")

if __name__=="__main__":
    run(*sys.argv[1:])
