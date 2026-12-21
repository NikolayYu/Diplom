import unittest
from control import changes, enrich, require
from orchestrator import Orchestrator
from unittest.mock import Mock

class Controls(unittest.TestCase):
    def setUp(self):
        self.bom={"components":[dict(name="Example",version="1")]}
        self.info=dict(url="https://files.pythonhosted.org/packages/example.whl",
                       archive_info={"hashes":{"sha256":"1"*64}})
        self.report=dict(install=[dict(metadata=dict(name="example",version="1"),
                                      download_info=self.info,requested=True)])

    def test_source_reference(self):
        enrich(self.bom,self.report)
        self.assertEqual(self.bom["components"][0]["externalReferences"][0]["url"],self.info["url"])

    def test_missing_origin(self):
        with self.assertRaises(ValueError): enrich(self.bom,{"install":[]})

    def test_unapproved_source(self):
        self.info["url"]="https://example.invalid/x.whl"
        with self.assertRaises(ValueError): enrich(self.bom,self.report)

    def test_bad_digest(self):
        self.info["archive_info"]["hashes"]["sha256"]="x"
        with self.assertRaises(ValueError): enrich(self.bom,self.report)

    def test_mismatch(self):
        self.bom["components"][0]["version"]="2"
        with self.assertRaises(ValueError): enrich(self.bom,self.report)

    def test_diff(self):
        self.assertEqual(changes({"x":"1","a":"0"},{"x":"2","b":"3"}),[
            dict(package="a",before="0",after=None),dict(package="b",before=None,after="3"),
            dict(package="x",before="1",after="2")])

    def test_boundary_and_missing_metric(self):
        obj=Mock()
        limits=dict(max_critical=1,max_high=3,max_medium=5,max_risk=60)
        metrics=dict(critical=1,high=3,medium=5,inheritedRiskScore=60)
        self.assertTrue(Orchestrator.evaluate_metrics(obj,metrics,limits))
        metrics.pop("high")
        self.assertFalse(Orchestrator.evaluate_metrics(obj,metrics,limits))

    def test_pipeline_config(self):
        import yaml
        from pathlib import Path
        for file in ("orchestrator.yaml","orchestrator-negative.yaml",".github/workflows/ci.yml"):
            self.assertTrue(yaml.safe_load(Path(file).read_text(encoding="utf-8")))
        cfg=yaml.safe_load(Path("orchestrator.yaml").read_text(encoding="utf-8"))
        self.assertIn("finalize", cfg["circuits"]["build"][-1]["cmd"])
        self.assertIn("check",cfg["circuits"]["release"][0]["cmd"])

    def test_changed_evidence(self):
        from control import check
        from unittest.mock import patch
        with patch("control.validate_revision"),patch("control.read",return_value=dict(version="t",files={"a":"old"})),patch("control.digest",return_value="new"):
            with self.assertRaisesRegex(ValueError,"изменились"): check("t")

    def test_uncovered_route(self):
        from control import check
        from unittest.mock import patch
        audit=dict(version="t",files={"a":"ok"},surface=dict(routes=["GET /"],checked=[]))
        with patch("control.validate_revision"),patch("control.read",return_value=audit),patch("control.digest",return_value="ok"):
            with self.assertRaisesRegex(ValueError,"покрытия"): check("t")

    def test_journal(self):
        from control import finalize
        from unittest.mock import patch
        for count in (23,22):
            audit=dict(sources=dict.fromkeys(range(23)))
            proof=dict(version="t",status="COMPLETED",sha256="ok",project_uuid="fixture")
            with patch("control.check"),patch("control.read",side_effect=[audit,proof,dict(components=count)]),patch("control.digest",return_value="ok"),patch("control.save") as save:
                if count==23:
                    finalize("t")
                    save.assert_called_once()
                else:
                    with self.assertRaises(ValueError): finalize("t")
                    save.assert_not_called()


    def test_metrics_review(self):
        from review import compare
        m=dict(components=23,critical=0,high=0,medium=0,low=0,unassigned=0,inheritedRiskScore=0)
        self.assertEqual(compare(m,m),{})
        self.assertEqual(compare(m,dict(m,medium=1)),{"medium":[0,1]})
        with self.assertRaises(ValueError): compare(m,{})

class RevisionTests(unittest.TestCase):
    def test_revision_mismatch_blocks(self):
        from control import validate_revision
        from unittest.mock import patch
        with patch("control.current_revision",return_value="a"*40), patch.dict("os.environ",{},clear=True):
            validate_revision({"commit":"a"*40})
            with self.assertRaisesRegex(ValueError,"изменилась"):
                validate_revision({"commit":"b"*40})
            with self.assertRaisesRegex(ValueError,"изменилась"):
                validate_revision({})
    def test_github_revision_mismatch_blocks(self):
        from control import validate_revision
        from unittest.mock import patch
        with patch("control.current_revision",return_value="a"*40), patch.dict("os.environ",{"GITHUB_SHA":"b"*40}):
            with self.assertRaisesRegex(ValueError,"GITHUB_SHA"):
                validate_revision({"commit":"a"*40})
