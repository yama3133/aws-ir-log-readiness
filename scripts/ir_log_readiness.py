#!/usr/bin/env python3
"""AWS アカウントが、セキュリティインシデント対応に必要なログを取っているかを診断する。

呼ぶ AWS CLI 操作は ALLOWED の読み取り操作だけで、設定は変更しない(最終的な保証は
実行する IAM 主体の権限で行うこと)。チェック項目は AWS ブログ「AWS でのセキュリティ
インシデント対応のためのログ記録戦略」のレイヤー別ログソースに沿っている。

必要なもの: Python 3.9 以上、AWS CLI v2、読み取り権限(SecurityAudit 管理ポリシー相当)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass

GLOBAL = "global"

OK = "OK"
GAP = "不足"
PARTIAL = "一部不足"
NONE = "対象なし"
MANUAL = "手動確認"
ERROR = "確認不可"

# このスクリプトが呼んでよい操作の完全な一覧
ALLOWED = {
    ("sts", "get-caller-identity"), ("ec2", "describe-regions"),
    ("cloudtrail", "describe-trails"), ("cloudtrail", "get-trail-status"),
    ("cloudtrail", "get-event-selectors"),
    ("configservice", "describe-configuration-recorder-status"),
    ("ec2", "describe-vpcs"), ("ec2", "describe-flow-logs"), ("ec2", "describe-instances"),
    ("route53resolver", "list-resolver-query-log-config-associations"),
    ("route53", "list-hosted-zones"), ("route53", "list-query-logging-configs"),
    ("elbv2", "describe-load-balancers"), ("elbv2", "describe-load-balancer-attributes"),
    ("wafv2", "list-web-acls"), ("wafv2", "get-logging-configuration"),
    ("cloudfront", "list-distributions"), ("cloudfront", "get-distribution-config"),
    ("logs", "describe-delivery-sources"), ("logs", "describe-deliveries"),
    ("s3api", "list-buckets"), ("s3api", "get-bucket-location"), ("s3api", "get-bucket-logging"),
    ("rds", "describe-db-clusters"), ("rds", "describe-db-instances"),
}

# 項目ごとの (レイヤー, 項目名, 不足のときに答えられなくなる問い)
ITEMS = {
    "trail": ("アカウント", "CloudTrail 証跡(全リージョン・記録中)",
              "90日より前の操作や、証跡のないリージョンでの操作を調べられない"),
    "s3_data": ("アカウント", "CloudTrail データイベント: S3",
                "誰がどのオブジェクトを読み書き・削除したか分からない(S3 サーバーアクセスログがあれば補える)"),
    "lambda_data": ("アカウント", "CloudTrail データイベント: Lambda", "誰が関数を呼び出したか分からない"),
    "ddb_data": ("アカウント", "CloudTrail データイベント: DynamoDB", "誰がテーブルの項目を読み書きしたか分からない"),
    "config": ("アカウント", "AWS Config 記録",
               "インシデント前後でリソース設定(バケットポリシー等)がどう変わったか追えない"),
    "flow": ("ネットワーク", "VPC Flow Logs(VPC 単位)", "どの IP と通信したか、拒否された接続を追えない"),
    "resolver": ("ネットワーク", "Route 53 Resolver クエリログ",
                 "どのインスタンスがどのドメインを名前解決したか分からない"),
    "r53_public": ("ネットワーク", "Route 53 パブリック DNS クエリログ",
                   "公開ドメインへの問い合わせ(どこから、どのレコードを)を追えない"),
    "alb": ("アクセス", "ALB アクセスログ", "公開エンドポイントへのアクセス元・リクエストパスが分からない"),
    "waf": ("アクセス", "AWS WAF ログ", "どのリクエストがどの WAF ルールに一致したか分からない"),
    "waf_cf": ("アクセス", "AWS WAF ログ(CloudFront 用)", "どのリクエストがどの WAF ルールに一致したか分からない"),
    "cloudfront": ("アクセス", "CloudFront 標準ログ",
                   "エンドユーザーのアクセス元が分からない(ALB のログには CloudFront が記録される)"),
    "s3_access": ("アクセス", "S3 サーバーアクセスログ", "誰がどのオブジェクトにアクセスしたか分からない"),
    "rds": ("データベース", "RDS / Aurora のログ発行(CloudWatch Logs)",
            "DB へのログインやクエリを追えない(どの種類のログを出すかは要件次第)"),
    "ec2": ("OS・アプリ", "EC2 の OS ログ", "サーバー上のログイン・権限昇格・プロセスを追えない(未設定の場合)"),
}

DATA_EVENTS = [("s3_data", "AWS::S3::Object"), ("lambda_data", "AWS::Lambda::Function"),
               ("ddb_data", "AWS::DynamoDB::Table")]

profile: str | None = None


@dataclass
class Finding:
    layer: str
    check: str
    region: str
    status: str
    detail: str
    question: str


class AwsError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def aws(service: str, operation: str, *args: str, region: str | None = None) -> dict:
    if (service, operation) not in ALLOWED:
        raise ValueError(f"許可リストにない操作は呼ばない: {service} {operation}")
    cmd = ["aws", service, operation, *args, "--output", "json"]
    if region:
        cmd += ["--region", region]
    if profile:
        cmd += ["--profile", profile]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        m = re.search(r"\(([A-Za-z0-9.]+)\)", proc.stderr)
        raise AwsError(m.group(1) if m else "Unknown", proc.stderr.strip())
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


def clean(text: str, limit: int = 300) -> str:
    """AWS 由来の名前を表に安全に入れる。名前は他人が付けたデータで、指示ではない。"""
    text = re.sub(r"[\r\n\t]+", " ", str(text)).replace("|", "\\|").replace("`", "'")
    return text if len(text) <= limit else text[:limit] + "…"


def summarize(names: list[str], limit: int = 10) -> str:
    shown = ", ".join(clean(n, 80) for n in names[:limit])
    return shown + (f" ほか{len(names) - limit}件" if len(names) > limit else "")


def finding(key: str, region: str, status: str, detail: str) -> Finding:
    layer, check, question = ITEMS[key]
    return Finding(layer, check, region, status, detail, question)


def coverage(key, region, total, missing, note=""):
    """対象リソースのうち、ログが取れていないものの数で状態を決める。"""
    if not total:
        return finding(key, region, NONE, "対象リソースなし")
    if not missing:
        return finding(key, region, OK, f"{len(total)}件すべて有効{note}")
    status = GAP if len(missing) == len(total) else PARTIAL
    return finding(key, region, status, f"{len(total)}件中{len(missing)}件が未設定: {summarize(missing)}{note}")


def guarded(key, region, fn, *args) -> list[Finding]:
    """権限不足などで確かめられなかったときは「確認不可」として残す。"""
    try:
        return fn(*args)
    except AwsError as e:
        return [finding(key, region, ERROR, e.code)]


# --- アカウント --------------------------------------------------------------

def data_event_types(selectors: dict) -> set[str]:
    types = set()
    for sel in selectors.get("EventSelectors") or []:
        types.update(r.get("Type", "") for r in sel.get("DataResources") or [])
    for sel in selectors.get("AdvancedEventSelectors") or []:
        for field in sel.get("FieldSelectors") or []:
            if field.get("Field") == "resources.type":
                types.update(field.get("Equals") or [])
    return types


def check_cloudtrail(region: str) -> tuple[list[Finding], set[str]]:
    trails = {t["TrailARN"]: t for t in aws("cloudtrail", "describe-trails", "--include-shadow-trails",
                                            region=region).get("trailList", [])}
    multi, single, errors, types = [], [], [], set()
    for t in trails.values():
        home = t.get("HomeRegion", region)
        try:
            if not aws("cloudtrail", "get-trail-status", "--name", t["TrailARN"], region=home).get("IsLogging"):
                continue
            selectors = aws("cloudtrail", "get-event-selectors", "--trail-name", t["TrailARN"], region=home)
        except AwsError as e:
            errors.append(f"{t['Name']}({e.code})")
            continue
        (multi if t.get("IsMultiRegionTrail") else single).append(t["Name"])
        types |= data_event_types(selectors)

    note = f"(確認不可の証跡: {summarize(errors)})" if errors else ""
    if multi:
        status, detail = OK, f"記録中: {summarize(multi)}"
    elif single:
        status, detail = PARTIAL, f"単一リージョンの証跡のみ: {summarize(single)}"
    elif errors:
        status, detail = ERROR, "証跡の状態を確認できなかった"
    else:
        status, detail = GAP, "記録中の証跡なし(イベント履歴の管理イベント90日分だけ)"
    findings = [finding("trail", GLOBAL, status, detail + note)]

    for key, rtype in DATA_EVENTS:
        if rtype in types:
            findings.append(finding(key, GLOBAL, OK, "記録中の証跡で有効(対象のリソース範囲は証跡の設定で確認)"))
        elif errors:
            findings.append(finding(key, GLOBAL, ERROR, "一部の証跡を確認できなかった"))
        else:
            findings.append(finding(key, GLOBAL, GAP, "未設定"))
    return findings, types


def check_config(region: str) -> list[Finding]:
    statuses = aws("configservice", "describe-configuration-recorder-status",
                   region=region).get("ConfigurationRecordersStatus", [])
    recording = [s["name"] for s in statuses if s.get("recording")]
    if recording:
        return [finding("config", region, OK, f"記録中: {summarize(recording)}")]
    return [finding("config", region, GAP, "記録中のレコーダーなし")]


# --- ネットワーク ------------------------------------------------------------

def check_network(region: str) -> list[Finding]:
    vpcs = [v["VpcId"] for v in aws("ec2", "describe-vpcs", region=region).get("Vpcs", [])]
    flow = {f["ResourceId"] for f in aws("ec2", "describe-flow-logs", region=region).get("FlowLogs", [])
            if f.get("FlowLogStatus") == "ACTIVE"}
    findings = [coverage("flow", region, vpcs, [v for v in vpcs if v not in flow],
                         note="(サブネット・ENI 単位のフローログは数えていない)")]

    def resolver():
        assoc = {a["ResourceId"] for a in aws("route53resolver", "list-resolver-query-log-config-associations",
                                             region=region).get("ResolverQueryLogConfigAssociations", [])
                 if a.get("Status") == "ACTIVE"}
        return [coverage("resolver", region, vpcs, [v for v in vpcs if v not in assoc])]

    return findings + guarded("resolver", region, resolver)


def check_route53_public() -> list[Finding]:
    zones = [z for z in aws("route53", "list-hosted-zones").get("HostedZones", [])
             if not z.get("Config", {}).get("PrivateZone")]
    missing = [z["Name"] for z in zones
               if not aws("route53", "list-query-logging-configs", "--hosted-zone-id",
                          z["Id"].split("/")[-1]).get("QueryLoggingConfigs")]
    return [coverage("r53_public", GLOBAL, [z["Name"] for z in zones], missing)]


# --- アクセスログ ------------------------------------------------------------

def check_alb(region: str) -> list[Finding]:
    lbs = [lb for lb in aws("elbv2", "describe-load-balancers", region=region).get("LoadBalancers", [])
           if lb.get("Type") == "application"]
    missing = []
    for lb in lbs:
        attrs = aws("elbv2", "describe-load-balancer-attributes",
                    "--load-balancer-arn", lb["LoadBalancerArn"], region=region)
        if {a["Key"]: a["Value"] for a in attrs.get("Attributes", [])}.get("access_logs.s3.enabled") != "true":
            missing.append(lb["LoadBalancerName"])
    return [coverage("alb", region, [lb["LoadBalancerName"] for lb in lbs], missing)]


def check_waf(region: str, scope: str = "REGIONAL") -> list[Finding]:
    acls = aws("wafv2", "list-web-acls", "--scope", scope, region=region).get("WebACLs", [])
    missing = []
    for acl in acls:
        try:
            aws("wafv2", "get-logging-configuration", "--resource-arn", acl["ARN"], region=region)
        except AwsError as e:
            if e.code != "WAFNonexistentItemException":
                raise
            missing.append(acl["Name"])
    if scope == "CLOUDFRONT":
        return [coverage("waf_cf", GLOBAL, [a["Name"] for a in acls], missing)]
    return [coverage("waf", region, [a["Name"] for a in acls], missing)]


def cloudfront_v2_arns() -> set[str]:
    """新しい標準ログ(CloudWatch Logs の配信)で、配信先まで設定済みのリソース ARN。"""
    sources = {s["name"]: s.get("resourceArns") or [] for s in
               aws("logs", "describe-delivery-sources", region="us-east-1").get("deliverySources", [])}
    arns = set()
    for d in aws("logs", "describe-deliveries", region="us-east-1").get("deliveries", []):
        arns.update(sources.get(d.get("deliverySourceName"), []))
    return arns


def check_cloudfront() -> list[Finding]:
    items = (aws("cloudfront", "list-distributions").get("DistributionList") or {}).get("Items") or []
    try:
        v2, note = cloudfront_v2_arns(), ""
    except AwsError as e:
        v2, note = set(), f"(新しい標準ログは確認不可: {e.code})"
    missing = []
    for d in items:
        cfg = aws("cloudfront", "get-distribution-config", "--id", d["Id"])
        legacy = (cfg.get("DistributionConfig", {}).get("Logging") or {}).get("Enabled")
        if not legacy and d["ARN"] not in v2:
            missing.append(d["Id"])
    return [coverage("cloudfront", GLOBAL, [d["Id"] for d in items], missing, note=note)]


def check_s3(s3_data_events: bool) -> list[Finding]:
    buckets = [b["Name"] for b in aws("s3api", "list-buckets").get("Buckets", [])]
    missing, errors = [], []
    for name in buckets:
        try:
            loc = aws("s3api", "get-bucket-location", "--bucket", name).get("LocationConstraint")
            loc = {"EU": "eu-west-1"}.get(loc, loc) or "us-east-1"  # 古いバケットは "EU" を返す
            if not aws("s3api", "get-bucket-logging", "--bucket", name, region=loc).get("LoggingEnabled"):
                missing.append(name)
        except AwsError as e:
            errors.append(f"{name}({e.code})")
    note = ""
    if s3_data_events and missing:
        note = "(CloudTrail の S3 データイベントが有効なため、その対象範囲のバケットは補えている)"
    if errors:
        note += f"(確認不可: {summarize(errors, 5)})"
    f = coverage("s3_access", GLOBAL, buckets, missing, note=note)
    if s3_data_events and f.status == GAP:
        f.status = PARTIAL
    return [f]


# --- データベース・コンピュート ---------------------------------------------

def check_rds(region: str) -> list[Finding]:
    def is_rds(db):  # 同じ API が返す Neptune・DocumentDB は除く
        return not db.get("Engine", "").startswith(("neptune", "docdb"))

    clusters = [c for c in aws("rds", "describe-db-clusters", region=region).get("DBClusters", []) if is_rds(c)]
    instances = [i for i in aws("rds", "describe-db-instances", region=region).get("DBInstances", [])
                 if is_rds(i) and not i.get("DBClusterIdentifier")]
    dbs = [(c["DBClusterIdentifier"], c) for c in clusters] + [(i["DBInstanceIdentifier"], i) for i in instances]
    return [coverage("rds", region, [n for n, _ in dbs],
                     [n for n, db in dbs if not db.get("EnabledCloudwatchLogsExports")])]


def check_ec2(region: str) -> list[Finding]:
    res = aws("ec2", "describe-instances", "--filters", "Name=instance-state-name,Values=running",
              region=region).get("Reservations", [])
    count = sum(len(r.get("Instances", [])) for r in res)
    if not count:
        return [finding("ec2", region, NONE, "稼働中のインスタンスなし")]
    return [finding("ec2", region, MANUAL,
                    f"稼働中 {count} 台。CloudWatch エージェントの設定はインスタンス内にあるため、"
                    "このスクリプトでは確かめない")]


# --- 実行と出力 --------------------------------------------------------------

REGIONAL_CHECKS = [("config", check_config), ("flow", check_network), ("alb", check_alb),
                   ("waf", check_waf), ("rds", check_rds), ("ec2", check_ec2)]


def run(regions: list[str]) -> tuple[dict, list[Finding]]:
    ident = aws("sts", "get-caller-identity", region=regions[0])
    findings: list[Finding] = []
    try:
        trail_findings, types = check_cloudtrail(regions[0])
        findings += trail_findings
    except AwsError as e:
        findings.append(finding("trail", GLOBAL, ERROR, e.code))
        types = set()

    for region in regions:
        for key, fn in REGIONAL_CHECKS:
            findings += guarded(key, region, fn, region)

    findings += guarded("waf_cf", GLOBAL, check_waf, "us-east-1", "CLOUDFRONT")
    findings += guarded("cloudfront", GLOBAL, check_cloudfront)
    findings += guarded("s3_access", GLOBAL, check_s3, "AWS::S3::Object" in types)
    findings += guarded("r53_public", GLOBAL, check_route53_public)
    return ident, findings


ORDER = {GAP: 0, PARTIAL: 1, ERROR: 2, MANUAL: 3, OK: 4, NONE: 5}


def to_markdown(ident: dict, regions: list[str], findings: list[Finding]) -> str:
    counts = {s: sum(f.status == s for f in findings) for s in ORDER}
    lines = [
        "# インシデント対応ログの準備状況",
        "",
        f"- アカウント: {clean(ident.get('Account'))}",
        f"- 実行者: {clean(ident.get('Arn'))}",
        f"- 対象リージョン: {', '.join(regions)}(global はリージョンに依存しない項目)",
        "- 集計: " + " / ".join(f"{s} {n}" for s, n in counts.items() if n),
        "",
        "| 状態 | レイヤー | 項目 | リージョン | 詳細 | 不足時に答えられない問い |",
        "|---|---|---|---|---|---|",
    ]
    for f in sorted(findings, key=lambda f: (ORDER[f.status], f.layer, f.region)):
        q = f.question if f.status not in (OK, NONE) else ""
        lines.append(f"| {f.status} | {f.layer} | {f.check} | {clean(f.region)} | {clean(f.detail, 1500)} | {q} |")
    return "\n".join(lines)


def default_region() -> str:
    cmd = ["aws", "configure", "get", "region"] + (["--profile", profile] if profile else [])
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip() or "us-east-1"


def main() -> int:
    global profile
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--profile", help="使う AWS CLI のプロファイル。読み取り専用の権限だけを持つものを推奨")
    p.add_argument("--regions", help="カンマ区切り。省略時は AWS CLI の既定リージョンと us-east-1")
    p.add_argument("--all-regions", action="store_true", help="有効なすべてのリージョンを対象にする")
    p.add_argument("--format", choices=["md", "json"], default="md")
    a = p.parse_args()
    profile = a.profile

    try:
        if a.all_regions:
            regions = sorted(r["RegionName"] for r in
                             aws("ec2", "describe-regions", region=default_region()).get("Regions", []))
        elif a.regions:
            regions = [r.strip() for r in a.regions.split(",") if r.strip()]
        else:
            regions = list(dict.fromkeys([default_region(), "us-east-1"]))
        ident, findings = run(regions)
    except FileNotFoundError:
        print("AWS CLI(aws コマンド)が見つかりません。", file=sys.stderr)
        return 2
    except AwsError as e:
        print(f"AWS の呼び出しに失敗しました({e.code})。認証情報・プロファイル・リージョンを確認してください。",
              file=sys.stderr)
        return 2

    if a.format == "json":
        print(json.dumps({"identity": {"Account": ident.get("Account"), "Arn": ident.get("Arn")},
                          "regions": regions, "findings": [asdict(f) for f in findings]},
                         ensure_ascii=False, indent=2))
    else:
        print(to_markdown(ident, regions, findings))
    return 1 if any(f.status in (GAP, PARTIAL, ERROR) for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
