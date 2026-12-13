"""Dependency-Track 4.14: ожидание импорта, анализа и согласованных метрик."""
import hashlib
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
import requests


def wait_analysis(url, receipt, headers, timeout=300, interval=3):
    uuid, token = receipt['project_uuid'], receipt['token']
    deadline = time.monotonic() + timeout
    last_reason = 'нет данных'
    while time.monotonic() < deadline:
        event = requests.get(f'{url}/api/v1/event/token/{token}', headers=headers, timeout=30)
        event.raise_for_status(); state = event.json()
        if type(state.get('processing')) is not bool: raise ValueError('Некорректный ответ о токене')
        if state.get('status') == 'FAILED': raise ValueError('Dependency-Track сообщил об ошибке анализа')
        if state['processing']:
            last_reason='обработка токена продолжается'; time.sleep(interval); continue
        project = requests.get(f'{url}/api/v1/project/{uuid}', headers=headers, timeout=30)
        project.raise_for_status(); project = project.json()
        imported, analyzed = project.get('lastBomImport'), project.get('lastVulnerabilityAnalysis')
        # В 4.14 статус токена false возможен и для неизвестного токена. Поэтому
        # дополнительно требуются отметки сервера и сопоставление findings/metrics.
        if not isinstance(imported, (int,float)) or not isinstance(analyzed, (int,float)) or imported < receipt['upload_started_ms'] - 5000 or imported <= receipt.get('previous_import_ms', 0) or analyzed < imported:
            last_reason='нет подтверждения импорта и последующего анализа проекта'; time.sleep(interval); continue
        response = requests.get(f'{url}/api/v1/metrics/project/{uuid}/current', headers=headers, timeout=30)
        if response.status_code == 204 or (response.ok and not response.text.strip()):
            last_reason='метрики ещё не готовы'; time.sleep(interval); continue
        response.raise_for_status(); metrics = response.json()
        required=('critical','high','medium','low','unassigned','inheritedRiskScore','lastOccurrence','components')
        if not isinstance(metrics,dict) or any(not isinstance(metrics.get(k),(int,float)) or isinstance(metrics.get(k),bool) or metrics[k]<0 for k in required) or metrics['lastOccurrence'] < analyzed:
            last_reason='метрики не обновлены после анализа'; time.sleep(interval); continue
        findings_resp=requests.get(f'{url}/api/v1/finding/project/{uuid}',headers=headers,timeout=30)
        findings_resp.raise_for_status(); findings=findings_resp.json()
        if not isinstance(findings,list): raise ValueError('Некорректный список обнаружений')
        counts=Counter(str(f.get('vulnerability',{}).get('severity','UNASSIGNED')).lower() for f in findings if not f.get('analysis',{}).get('isSuppressed',False))
        if any(metrics[k] != counts[k] for k in ('critical','high','medium','low','unassigned')):
            last_reason='метрики ещё не согласованы со списком обнаружений'; time.sleep(interval); continue
        return metrics, {'lastBomImport':imported,'lastVulnerabilityAnalysis':analyzed,'lastOccurrence':metrics['lastOccurrence'],'finding_count':sum(counts.values()),'token_processing':False}
    raise TimeoutError('Не получено подтверждение завершения анализа: '+last_reason)


def main():
    if len(sys.argv) not in (5,6):
        print('Использование: dt_analysis.py URL проект версия отчёт [квитанция]'); return 2
    url,project,version,report=sys.argv[1:5]
    receipt_path=Path(sys.argv[5]) if len(sys.argv)==6 else Path('artifacts')/f'upload-{version}.json'
    report=Path(report); proof=Path(str(report)+'.proof.json'); report.unlink(missing_ok=True); proof.unlink(missing_ok=True)
    try:
        receipt=json.loads(receipt_path.read_text(encoding='utf-8'))
        if receipt['project']!=project or receipt['version']!=version: raise ValueError('Квитанция не соответствует проекту и версии')
        headers={'X-Api-Key':os.environ['DT_API_KEY']}
        print('Ожидание окончания задач токена, анализа и обновления метрик...',flush=True)
        metrics, evidence=wait_analysis(url,receipt,headers)
        report.parent.mkdir(parents=True,exist_ok=True)
        report.write_text(json.dumps(metrics,ensure_ascii=False,indent=2),encoding='utf-8')
        evidence.update({'status':'COMPLETED','method':'dt-4.14-project-analysis-and-metrics','version':version,'project_uuid':receipt['project_uuid'],'sha256':hashlib.sha256(report.read_bytes()).hexdigest()})
        proof.write_text(json.dumps(evidence,ensure_ascii=False,indent=2),encoding='utf-8')
        print(f"Анализ завершён: импорт={evidence['lastBomImport']}, анализ={evidence['lastVulnerabilityAnalysis']}, метрики={evidence['lastOccurrence']}; обнаружений={evidence['finding_count']}")
        print(f"Метрики: critical={metrics['critical']}, high={metrics['high']}, medium={metrics['medium']}, risk={metrics['inheritedRiskScore']}")
        return 0
    except (OSError,KeyError,ValueError,TypeError,requests.RequestException,TimeoutError) as e:
        print(f'Ошибка анализа Dependency-Track: {e}'); return 1

if __name__=='__main__': sys.exit(main())
