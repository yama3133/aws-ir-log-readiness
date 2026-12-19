# aws-ir-log-readiness

[English](README.md) | 日本語

AWS アカウントが、セキュリティインシデント対応に必要なログを取っているかを診断するツールです。Claude Code の Skill としても、単体のスクリプトとしても使えます。

チェック項目は、AWS ブログ「[AWS でのセキュリティインシデント対応のためのログ記録戦略](https://aws.amazon.com/jp/blogs/news/logging-strategies-for-security-incident-response/)」のレイヤー別ログソースに沿っています。足りないログは「インシデント時に答えられなくなる問い」として一覧にします。

## 特徴

- 呼ぶ AWS CLI 操作は、コード内の許可リスト(`ALLOWED`)にある読み取り操作だけです。最終的な保証は IAM で行うので、書き込み権限のないプロファイルで実行してください
- 依存は Python 3.9 以上と AWS CLI v2 だけです(boto3 は不要)。エンドポイントやエイリアスなど、実行環境の AWS CLI 設定に従います
- 結果は Markdown の表か JSON で出ます。出力にはアカウント ID・実行者の ARN・リソース名が含まれるので、共有前に確認してください

## 使い方

```bash
python3 -I scripts/ir_log_readiness.py
```

```bash
python3 -I scripts/ir_log_readiness.py --profile readonly --regions ap-northeast-1,us-east-1 --format json
```

リージョンを省略すると、AWS CLI の既定リージョンと us-east-1 を見ます。`--all-regions` で有効な全リージョンを見ます。

終了コードは、不足なしで 0、不足または確認不可ありで 1、実行できなかった場合(認証エラー・AWS CLI の不在など)で 2 です。

### Claude Code の Skill として使う

このフォルダを Skill のフォルダに置きます。

```bash
git clone https://github.com/yama3133/aws-ir-log-readiness.git
ln -s "$(pwd)/aws-ir-log-readiness" ~/.claude/skills/aws-ir-log-readiness
```

「インシデント対応の準備ができているか診断して」のように頼むと、Skill が読み込まれます。

## 確かめる項目

| レイヤー | 項目 | 範囲 |
|---|---|---|
| アカウント | CloudTrail 証跡(全リージョン・記録中) | アカウント全体 |
| アカウント | CloudTrail データイベント(S3・Lambda・DynamoDB) | アカウント全体 |
| アカウント | AWS Config の記録 | リージョンごと |
| ネットワーク | VPC Flow Logs、Route 53 Resolver クエリログ | VPC ごと |
| ネットワーク | Route 53 パブリック DNS クエリログ | パブリックホストゾーンごと |
| アクセス | ALB アクセスログ、AWS WAF ログ | リソースごと |
| アクセス | CloudFront 標準ログ(従来形式と CloudWatch Logs 配信の両方) | ディストリビューションごと |
| アクセス | S3 サーバーアクセスログ | バケットごと |
| データベース | RDS / Aurora のログ発行 | DB ごと |
| OS・アプリ | EC2 の OS ログ | 稼働台数だけ表示(手動確認) |

確かめていないこと(サブネット単位のフローログ、ログの保存期間など)は [SKILL.md](SKILL.md) にまとめています。

## 必要な権限

AWS 管理ポリシー `SecurityAudit` で足りる想定です(未検証)。

## テスト

AWS を呼ばずに判定ロジックを確かめます。

```bash
python3 -m unittest discover -s tests
```

## ライセンス

[MIT](LICENSE)

このプロジェクトは AWS の公式なものではなく、AWS の承認も受けていません。
