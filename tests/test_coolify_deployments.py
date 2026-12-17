import unittest
from unittest.mock import patch
import coolify_deployments as d
A="ewcwgvdmwr5r0rwgddt7ga1f"
D="abcdef1234567890"
SHA="a"*40
class DeploymentTests(unittest.TestCase):
    @patch("coolify_deployments.php_json")
    def test_inputs_fail_closed(self,php):
        for call in (lambda:d.list_applications(100),lambda:d.list_deployments(A,commit='";system("id")'),lambda:d.deployment_status(A,'$x"),foo'),lambda:d.deployment_logs(A,D,before_order=-1)):
            with self.assertRaises(ValueError): call()
        php.assert_not_called()
    @patch("coolify_deployments.php_json")
    def test_list_commit_and_scope(self,php):
        php.return_value={"items":[{"status":"finished","commit":SHA}]}
        r=d.list_deployments(A,commit=SHA)
        code=php.call_args.args[0]
        self.assertIn('where("application_id",(string)$a->id)',code)
        self.assertIn('where("commit","'+SHA+'")',code)
        self.assertEqual(r["items"][0]["deployment_state"],"succeeded")
    @patch("coolify_deployments.php_json")
    def test_logs_are_scoped_redacted_bounded(self,php):
        php.return_value={"status":"failed","items":[{"output":"password=example-secret"}]}
        result=d.deployment_logs(A,D,before_order=10)
        code=php.call_args.args[0]
        self.assertIn('where("deployment_uuid","'+D+'")',code)
        self.assertIn('where("application_id",(string)$a->id)',code)
        self.assertIn('($entry["hidden"]??true)!==false',code)
        self.assertIn('redactLogText',code)
        self.assertIn('$budget=12000',code)
        self.assertNotIn('example-secret',result["items"][0]["output"])
        self.assertEqual(result["deployment_state"],"failed")
    @patch("coolify_deployments.php_json")
    def test_status_not_runtime(self,php):
        php.return_value={"status":"in_progress"}
        self.assertEqual(d.deployment_status(A,D)["deployment_state"],"running")

    @patch("coolify_deployments.php_json")
    def test_offsets_beyond_previous_pagination_cap(self,php):
        php.return_value={"items":[],"offset":10050,"has_more":False}
        self.assertEqual(d.list_applications(offset=10050)["offset"],10050)
        self.assertIn("skip(10050)",php.call_args.args[0])
        self.assertEqual(d.list_deployments(A,offset=10050)["offset"],10050)
        with self.assertRaises(ValueError):d.list_applications(offset=9007199254740992)
