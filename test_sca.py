import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import dt_analysis

class Response:
 def __init__(self,value): self.value=value; self.status_code=200; self.ok=True; self.text=json.dumps(value)
 def raise_for_status(self): pass
 def json(self): return self.value

class AnalysisTests(unittest.TestCase):
 def setUp(self):
  self.receipt={'project_uuid':'u','token':'t','upload_started_ms':10000}
  self.project={'lastBomImport':11000,'lastVulnerabilityAnalysis':12000}
  self.metrics={'critical':0,'high':0,'medium':1,'low':0,'unassigned':0,'inheritedRiskScore':3,'lastOccurrence':13000,'components':2}
  self.findings=[{'vulnerability':{'severity':'MEDIUM'},'analysis':{'isSuppressed':False}}]
 def test_valid_completion_and_matching_findings(self):
  replies=[Response({'processing':False}),Response(self.project),Response(self.metrics),Response(self.findings)]
  with patch('dt_analysis.requests.get',side_effect=replies):
   m,e=dt_analysis.wait_analysis('http://test',self.receipt,{},timeout=1,interval=0)
  self.assertEqual(m['medium'],1); self.assertEqual(e['lastVulnerabilityAnalysis'],12000)
 def test_false_token_without_analysis_is_not_completion(self):
  with patch('dt_analysis.requests.get',side_effect=lambda u,**k:Response({'processing':False}) if '/token/' in u else Response({'lastBomImport':11000})), patch('dt_analysis.time.sleep'):
   with self.assertRaises(TimeoutError): dt_analysis.wait_analysis('http://test',self.receipt,{},timeout=.01,interval=0)
 def test_stale_metrics_rejected(self):
  stale=dict(self.metrics,lastOccurrence=11999)
  with patch('dt_analysis.requests.get',side_effect=lambda u,**k:Response({'processing':False}) if '/token/' in u else Response(self.project) if '/project/u' in u and '/metrics/' not in u else Response(stale)), patch('dt_analysis.time.sleep'):
   with self.assertRaises(TimeoutError): dt_analysis.wait_analysis('http://test',self.receipt,{},timeout=.01,interval=0)
 def test_disagreeing_findings_rejected(self):
  wrong=dict(self.metrics,medium=0)
  def get(u,**k):
   return Response({'processing':False}) if '/token/' in u else Response(self.project) if '/project/u' in u and '/metrics/' not in u and '/finding/' not in u else Response([]) if '/finding/' in u else Response(wrong)
  # Metrics match empty findings here; use a conflicting finding instead.
  def conflict(u,**k): return Response(self.findings) if '/finding/' in u else get(u,**k)
  with patch('dt_analysis.requests.get',side_effect=conflict),patch('dt_analysis.time.sleep'):
   with self.assertRaises(TimeoutError): dt_analysis.wait_analysis('http://test',self.receipt,{},timeout=.01,interval=0)
if __name__=='__main__': unittest.main()
