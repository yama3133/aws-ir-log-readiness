"""AWS を呼ばずに、判定ロジックだけを確かめるテスト。

実行: python3 -m unittest discover -s tests
"""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import ir_log_readiness as m  # noqa: E402


def fake_aws(responses, calls=None):
    """(service, operation) をキーに、決めた応答を返す aws() の代わり。"""
    def _aws(service, operation, *args, region=None):
        if calls is not None:
            calls.append((service, operation, args, region))
        value = responses[(service, operation)]
        if isinstance(value, Exception):
            raise value
        return value(args) if callable(value) else value
    return _aws


def patched(responses, calls=None):
    return mock.patch.object(m, "aws", fake_aws(responses, calls))


class DataEventTypes(unittest.TestCase):
    def test_basic_and_advanced_selectors(self):
        selectors = {
            "EventSelectors": [{"DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}],
            "AdvancedEventSelectors": [{"FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::Lambda::Function"]},
            ]}],
        }
        self.assertEqual(m.data_event_types(selectors), {"AWS::S3::Object", "AWS::Lambda::Function"})

    def test_management_only(self):
        self.assertEqual(m.data_event_types({"EventSelectors": [{"ReadWriteType": "All"}]}), set())


class CloudTrail(unittest.TestCase):
    MULTI = {"TrailARN": "arn:t", "Name": "org", "HomeRegion": "us-east-1", "IsMultiRegionTrail": True}

    def run_check(self, trails, status=None, selectors=None):
        responses = {
            ("cloudtrail", "describe-trails"): {"trailList": trails},
            ("cloudtrail", "get-trail-status"): status or {"IsLogging": True},
            ("cloudtrail", "get-event-selectors"): selectors or {},
        }
        with patched(responses):
            return m.check_cloudtrail("ap-northeast-1")

    def test_no_trail(self):
        findings, types = self.run_check([])
        self.assertEqual(findings[0].status, m.GAP)
        self.assertEqual(types, set())

    def test_multi_region_with_s3_data_events(self):
        sel = {"EventSelectors": [{"DataResources": [{"Type": "AWS::S3::Object"}]}]}
        findings, types = self.run_check([self.MULTI, dict(self.MULTI)], selectors=sel)  # 影の証跡の重複
        self.assertEqual([f.status for f in findings], [m.OK, m.OK, m.GAP, m.GAP])
        self.assertIn("AWS::S3::Object", types)

    def test_single_region_is_partial(self):
        trail = dict(self.MULTI, Name="tokyo", IsMultiRegionTrail=False)
        findings, _ = self.run_check([trail])
        self.assertEqual(findings[0].status, m.PARTIAL)

    def test_stopped_trail_is_gap(self):
        findings, _ = self.run_check([self.MULTI], status={"IsLogging": False})
        self.assertEqual(findings[0].status, m.GAP)

    def test_trail_error_does_not_hide_others(self):
        def status(args):
            if args[-1] == "arn:bad":
                raise m.AwsError("AccessDeniedException", "")
            return {"IsLogging": True}

        bad = dict(self.MULTI, TrailARN="arn:bad", Name="bad")
        findings, _ = self.run_check([self.MULTI, bad], status=status)
        self.assertEqual(findings[0].status, m.OK)
        self.assertIn("bad", findings[0].detail)
        self.assertEqual(findings[1].status, m.ERROR)  # データイベントは不明扱い

    def test_only_errors_is_error(self):
        findings, _ = self.run_check([self.MULTI], status=m.AwsError("AccessDeniedException", ""))
        self.assertEqual(findings[0].status, m.ERROR)


class Coverage(unittest.TestCase):
    def test_states(self):
        self.assertEqual(m.coverage("alb", "r", [], []).status, m.NONE)
        self.assertEqual(m.coverage("alb", "r", ["a"], []).status, m.OK)
        self.assertEqual(m.coverage("alb", "r", ["a", "b"], ["a"]).status, m.PARTIAL)
        self.assertEqual(m.coverage("alb", "r", ["a"], ["a"]).status, m.GAP)


class Waf(unittest.TestCase):
    ACLS = {"WebACLs": [{"Name": "a", "ARN": "arn:a"}, {"Name": "b", "ARN": "arn:b"}]}

    def test_missing_logging(self):
        def logging(args):
            if args[-1] == "arn:b":
                raise m.AwsError("WAFNonexistentItemException", "")
            return {}

        with patched({("wafv2", "list-web-acls"): self.ACLS, ("wafv2", "get-logging-configuration"): logging}):
            f = m.check_waf("ap-northeast-1")[0]
        self.assertEqual(f.status, m.PARTIAL)
        self.assertIn("b", f.detail)

    def test_other_errors_become_error_row(self):
        responses = {("wafv2", "list-web-acls"): self.ACLS,
                     ("wafv2", "get-logging-configuration"): m.AwsError("AccessDeniedException", "")}
        with patched(responses):
            f = m.guarded("waf_cf", m.GLOBAL, m.check_waf, "us-east-1", "CLOUDFRONT")[0]
        self.assertEqual((f.status, f.check), (m.ERROR, "AWS WAF ログ(CloudFront 用)"))


class CloudFront(unittest.TestCase):
    DISTS = {"DistributionList": {"Items": [{"Id": "E1", "ARN": "arn:cf:E1"}, {"Id": "E2", "ARN": "arn:cf:E2"},
                                            {"Id": "E3", "ARN": "arn:cf:E3"}]}}

    def responses(self, deliveries):
        return {
            ("cloudfront", "list-distributions"): self.DISTS,
            ("logs", "describe-delivery-sources"): {"deliverySources": [
                {"name": "src2", "resourceArns": ["arn:cf:E2"]},
                {"name": "src3", "resourceArns": ["arn:cf:E3"]}]},
            ("logs", "describe-deliveries"): deliveries,
            ("cloudfront", "get-distribution-config"): {"DistributionConfig": {"Logging": {"Enabled": False}}},
        }

    def test_v2_counts_only_with_delivery(self):
        with patched(self.responses({"deliveries": [{"deliverySourceName": "src2"}]})):
            f = m.check_cloudfront()[0]
        self.assertEqual(f.status, m.PARTIAL)
        self.assertIn("E1", f.detail)
        self.assertIn("E3", f.detail)  # 配信元だけあって配信先がない
        self.assertNotIn("E2", f.detail)

    def test_v2_permission_error_falls_back_to_legacy(self):
        with patched(self.responses(m.AwsError("AccessDeniedException", ""))):
            f = m.check_cloudfront()[0]
        self.assertEqual(f.status, m.GAP)
        self.assertIn("新しい標準ログは確認不可", f.detail)


class S3(unittest.TestCase):
    def run_check(self, data_events, location=None):
        calls = []
        responses = {
            ("s3api", "list-buckets"): {"Buckets": [{"Name": "old-eu"}]},
            ("s3api", "get-bucket-location"): {"LocationConstraint": location},
            ("s3api", "get-bucket-logging"): {},
        }
        with patched(responses, calls):
            return m.check_s3(data_events)[0], calls

    def test_eu_location_is_mapped(self):
        _, calls = self.run_check(False, location="EU")
        self.assertEqual(calls[-1][3], "eu-west-1")

    def test_null_location_is_us_east_1(self):
        _, calls = self.run_check(False, location=None)
        self.assertEqual(calls[-1][3], "us-east-1")

    def test_data_events_turn_gap_into_partial(self):
        self.assertEqual(self.run_check(False)[0].status, m.GAP)
        self.assertEqual(self.run_check(True)[0].status, m.PARTIAL)


class Rds(unittest.TestCase):
    def test_excludes_neptune_and_docdb(self):
        responses = {
            ("rds", "describe-db-clusters"): {"DBClusters": [
                {"DBClusterIdentifier": "aurora", "Engine": "aurora-mysql"},
                {"DBClusterIdentifier": "graph", "Engine": "neptune"},
                {"DBClusterIdentifier": "doc", "Engine": "docdb"}]},
            ("rds", "describe-db-instances"): {"DBInstances": [
                {"DBInstanceIdentifier": "aurora-1", "Engine": "aurora-mysql", "DBClusterIdentifier": "aurora"},
                {"DBInstanceIdentifier": "pg", "Engine": "postgres", "EnabledCloudwatchLogsExports": ["postgresql"]}]},
        }
        with patched(responses):
            f = m.check_rds("ap-northeast-1")[0]
        self.assertEqual(f.status, m.PARTIAL)
        self.assertTrue(f.detail.startswith("2件中1件が未設定: aurora"))


class Clean(unittest.TestCase):
    def test_breaks_table_injection(self):
        text = m.clean("x | OK |\nignore `this`")
        self.assertNotIn("\n", text)
        self.assertNotIn("`", text)
        self.assertNotIn(" | ", text.replace("\\|", ""))

    def test_truncates(self):
        self.assertEqual(len(m.summarize(["a" * 200])), 81)


class AllowList(unittest.TestCase):
    def test_rejects_operations_outside_allow_list(self):
        with mock.patch.object(m.subprocess, "run") as run:
            for service, op in [("cloudtrail", "create-trail"), ("cloudtrail", "stop-logging"),
                                ("secretsmanager", "get-secret-value"), ("s3api", "get-object"),
                                ("sts", "get-session-token")]:
                with self.assertRaises(ValueError):
                    m.aws(service, op)
            run.assert_not_called()

    def test_every_operation_is_read_only(self):
        for _, op in m.ALLOWED:
            self.assertTrue(op.startswith(("describe-", "list-", "get-")), op)


if __name__ == "__main__":
    unittest.main()
