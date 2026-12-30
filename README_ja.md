# Redmine Auth SAML

English: [README.md](README.md)

Redmine / RedMica に SAML 2.0 (SP) ログインを追加するプラグインです。
SAML の検証には [ruby-saml](https://github.com/SAML-Toolkits/ruby-saml) 1.18.1 以上を使います
(それより前の版には署名検証回避などの脆弱性があります)。

## 対応環境

- Redmine 6.1 / 7.0、RedMica 4.2
- Ruby 3.2 以上 (RedMica 4.2 は 3.3 以上)
- MySQL、MariaDB、PostgreSQL、SQLite

## インストール

```sh
cd /path/to/redmine
git clone https://github.com/kaishuu0123/redmine_auth_saml.git plugins/redmine_auth_saml   # ディレクトリ名は redmine_auth_saml 固定
bundle install
bundle exec rails redmine:plugins:migrate RAILS_ENV=production
# Redmine を再起動
```

アンインストール:

```sh
bundle exec rails redmine:plugins:migrate NAME=redmine_auth_saml VERSION=0 RAILS_ENV=production
```

## 事前の確認

- 「管理 > 設定 > 全般」の **ホスト名** と **プロトコル** を実際の URL に合わせてください。
  ACS URL などはリクエストの Host ヘッダではなく、この設定値から作ります。
- 本番では **HTTPS** を使ってください。
- サーバーの時刻を NTP で合わせてください。

## 設定

### 導入時の初期値

「ユーザーの自動作成」は**有効**です。**IdP で認証できる人は全員、Redmine のアカウントを持てます**
(「ユーザーによるアカウント登録」が無効でも、有効なアカウントができます)。利用者を限る場合は、IdP 側で割り当てを絞るか、この設定を無効にしてください。

既存の利用者を IdP に結び付けるには、「ユーザー自身による連携」か「メールアドレスで自動連携」(どちらも初期値は無効) を有効にします。
どちらも無効のままだと、IdP のメールアドレスやログインIDが既存の利用者と同じ場合は、ログインできません。違う場合は、別の新しいアカウントが作られます。

### 一覧

「管理 > プラグイン > Redmine Auth SAML > 設定」で行います。

| SP の値 | 内容 (ホスト名が `redmine.example.com` の場合) |
|---|---|
| ACS URL | `https://redmine.example.com/saml/acs` |
| SP エンティティID | `https://redmine.example.com/saml/metadata` (変更可) |
| メタデータ | `https://redmine.example.com/saml/metadata` |

| 設定項目 | 内容 |
|---|---|
| IdP エンティティID / SSO URL / 証明書 | IdP の画面に表示される値。SSO URL は HTTP-Redirect バインディング |
| 識別子の属性名 | アカウントを特定する値。空欄なら NameID。**変わらず、再利用されない値**にしてください |
| ログインIDの属性名 | ユーザー自動作成時のログインID。空欄ならメールアドレス |
| メールアドレス / 名 / 姓の属性名 | 初期値は `email` / `firstName` / `lastName` |
| ユーザー自身による連携 | 初期値は無効。無効の間は、管理者アカウントは連携できません |
| メールアドレスで自動連携 | 初期値は無効 |
| ユーザーの自動作成 | 初期値は有効 |
| SHA-1署名 | 初期値は無効 |

## 重要な操作の前の再認証 (sudo モード)

Redmine は、API キーの表示やユーザーの管理などの前にパスワードの再入力を求めます (`sudo_mode`、既定で有効)。
SAML で作られたアカウントの利用者はパスワードを知らないため、SAML でログインした利用者には、次のどちらかで対応します。

パスワードでのログインと違い、SAML でログインしただけでは再確認済みになりません (IdP のログインが残っていると、何も入力せずに
入れるためです)。重要な操作の前に、一度「IdPで再認証」が必要です。

* **IdP で再認証する (既定)**: パスワード欄の上に「IdPで再認証」ボタンを出します。IdP には `ForceAuthn` を指定して
  再ログインを求め、戻ったときに 署名されたアサーションの `AuthnInstant` を確認します。指定を無視する IdP では再認証に失敗します。
  **Keycloak は `AuthnInstant` に応答を作った時刻を入れるため、この確認だけでは再認証の省略を見抜けません**
  (ブラウザでリクエストから `ForceAuthn` を外すと、パスワードなしで通ります)。下の「AuthnRequest への署名」を
  設定し、IdP で署名を必須にしてください。
  入力中の内容は引き継がれないため、戻ったあとに操作し直してください。パスワードを持つ利用者は、従来どおりパスワードでも確認できます。
* **再確認を省く (設定「パスワードの再確認」、既定は無効)**: `ForceAuthn` による再認証に対応していない IdP 向けです。
  SAML でログインした利用者には再確認を求めません。その分、ログインしたままの端末を他人が操作した場合の歯止めがなくなります。
  パスワードでログインした利用者には、これまでどおり求めます。

### AuthnRequest への署名

任意の設定です。SP の証明書と秘密鍵を設定すると AuthnRequest に署名します (RSA-SHA256)。IdP が署名を必須にすれば、
利用者はリクエストを書き換えられません。Keycloak で再認証を使う場合は設定してください。鍵は次のように作れます。

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=redmine-auth-saml" -keyout sp.key -out sp.crt
```

`sp.crt` と `sp.key` の中身を「SPの署名用証明書」「SPの署名用秘密鍵」に貼ります。秘密鍵はデータベースに平文で保存されます。

## ログアウト (シングルログアウト)

通常、Redmine でログアウトしても IdP のログインは残り、もう一度ボタンを押すとパスワードなしでログインできます。
設定「IdPのログアウト」(既定は無効) を有効にすると、SAML でログインした利用者がログアウトしたときに、IdP からもログアウトします。
同じ IdP を使うほかのサービスにも影響します。

* 「IdPのログアウトURL」を設定してください。空欄の場合は Redmine だけをログアウトします。
* IdP には、この Redmine のログアウト URL (`https://<ホスト名とパス>/saml/slo`) を登録してください。
* 署名用の鍵を設定していると、ログアウト要求にも署名します。
* IdP からの応答は内容を読まず、Redmine のトップページに戻します (この時点で Redmine はログアウト済みです)。

| IdPの例 | シングルログアウト |
| --- | --- |
| Keycloak | 対応 |
| Microsoft Entra ID | 対応 |
| Okta | 対応 (SP の署名用証明書が必要) |
| Google Workspace | 非対応 (ログアウト URL を登録できません) |


## アカウントの連携

IdP が送るメールアドレスは信頼する前提です。利用者が IdP で他人のアドレスを確認なしに設定できる場合は、
「ユーザーの自動作成」を無効にするか、「ユーザーによるアカウント登録」を手動での有効化にしてください。

SAML の識別子と Redmine ユーザーの対応はデータベースに保存します。ログイン時の順序は次の通りです。

1. 保存済みの連携があれば、そのユーザーでログインします。
2. 「メールアドレスで自動連携」が有効なら、**主メールアドレス**が一致する有効な**非管理者**ユーザーと連携します。
   追加メールアドレス、ロック中・未有効のユーザー、同じ IdP で連携済みのユーザーは対象外です。
3. 「ユーザーの自動作成」が有効なら、新しいユーザー(非管理者)を作ります。
4. どれにも当てはまらなければ拒否します。

**管理者アカウントは自動では連携しません。** 設定「ユーザー自身による連携」を有効にしてから、パスワードでログインし、「個人設定」右上の「SAMLログイン」から
自分で連携してください(管理者以外も利用できます)。本人には、連携と解除のときにセキュリティ通知メールが届きます。連携の解除は同じ画面、
全ユーザー分の一覧と連携解除は「管理 > SAML連携ユーザー」で行えます。

メールアドレス連携は、IdP がメールアドレスの正しさを保証できる場合だけ有効にしてください。
また、Redmine のユーザー自己登録を許可している場合、他人のメールアドレスで先に登録されたアカウントに
連携される恐れがあります。併用する場合は注意してください。

### ユーザー自動作成とユーザー登録設定

| Redmine の「ユーザーによるアカウント登録」 | 作成されるユーザー |
|---|---|
| メールでアカウントを有効化 | 未有効。有効化メールを送信 |
| 手動でアカウントを有効化 | 未有効。管理者の承認が必要 |
| 自動でアカウントを有効化 / 無効 | すぐに有効 |

必須のユーザーカスタムフィールドがある場合や、姓名・メールアドレスが送られない場合は作成に失敗します。

## Redmine 本体の機能との関係

- パスワードログインはそのまま使えます。IdP の設定を誤っても管理者が締め出されることはありません。
- ロック中のユーザーは SAML でもログインできません。
- Redmine の二要素認証を有効にしているユーザーは、SAML の後にも確認コードが必要です。
- パスワードの有効期限や「次回ログイン時にパスワード変更」は SAML ログインにも適用されます。
  自動作成ユーザーはランダムなパスワードを持つため、有効期限を使う場合は
  「パスワードを忘れた方」からの再設定が必要になります。

## 対応していない機能

- IdP 起点のシングルログアウト (IdP 側でログアウトしても、Redmine のログインは残ります)
- 暗号化アサーション
- IdP 起点 (IdP-initiated) のログイン。必ず Redmine のログイン画面から開始してください
- IdP メタデータ XML の取り込み、複数 IdP の同時利用

## IdP ごとの設定手順

画面の名称は各サービスの更新で変わることがあります。実環境で確認したのは **Keycloak 26.8 だけ**です (ログイン、ユーザー作成、sudo モードの再認証)。
Entra ID、Okta、Google Workspace では未確認です。

### Microsoft Entra ID

参考: [SAML SSO の有効化](https://learn.microsoft.com/entra/identity/enterprise-apps/add-application-portal-setup-sso)、
[クレームのカスタマイズ](https://learn.microsoft.com/entra/identity-platform/saml-claims-customization)、
[SAML トークンのクレーム](https://learn.microsoft.com/entra/identity-platform/reference-saml-tokens)

1. Microsoft Entra 管理センターの「Entra ID > エンタープライズ アプリ」で独自のアプリケーションを作成します。
2. 「シングル サインオン > SAML > 基本的な SAML 構成」を編集します。
   - 識別子 (エンティティ ID): SP エンティティID
   - 応答 URL (Assertion Consumer Service URL): ACS URL
3. 「SAML 証明書」から **証明書 (Base64)** をダウンロードし、中身を「IdP の署名用証明書」に貼ります。
4. 「セットアップ」欄の **ログイン URL** を「IdP SSO URL」に、**Microsoft Entra 識別子**
   (`https://sts.windows.net/<テナントID>/`、末尾の `/` も含む)を「IdP エンティティID」に設定します。
5. 属性名には次のクレーム URI をそのまま入力します。

   | プラグインの設定 | 値 |
   |---|---|
   | 識別子の属性名 | `http://schemas.microsoft.com/identity/claims/objectidentifier` |
   | ログインIDの属性名 | 空欄、または `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` (UPN) |
   | メールアドレス | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` |
   | 名 | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname` |
   | 姓 | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname` |

   識別子には、変更されないオブジェクトIDを推奨します(既定の NameID は UPN で、変わることがあります)。
   メールのクレームは、ユーザーにメールアドレスが設定されていないと送られません。
6. 「ユーザーとグループ」で利用者を割り当てます。

署名オプションは既定(アサーションへの署名、SHA-256)のままで動作する想定です。

### Okta

参考: [SAML app integration の項目](https://help.okta.com/en-us/content/topics/apps/aiw-saml-reference.htm)

1. 管理コンソールの「Applications > Create App Integration > SAML 2.0」を選びます。
2. SAML 設定:
   - Single sign-on URL: ACS URL
   - Audience URI (SP Entity ID): SP エンティティID
   - Name ID format: 任意(プラグイン側を「IdPの既定値」にした場合)
   - 詳細設定の Assertion Signature: **Signed**、Signature / Digest Algorithm: SHA-256
3. Attribute Statements:

   | Name | Value |
   |---|---|
   | `email` | `user.email` |
   | `firstName` | `user.firstName` |
   | `lastName` | `user.lastName` |

4. 作成後に表示される SAML の設定手順から、Identity Provider Single Sign-On URL、
   Identity Provider Issuer、X.509 Certificate を転記します。
5. 利用者をアプリに割り当てます。

識別子を NameID 以外にする場合は、Okta の変更されないユーザーID (`user.id`) を属性として追加し、
その属性名を「識別子の属性名」に指定してください。

### Keycloak

参考: [Server Administration Guide - Creating a SAML client](https://www.keycloak.org/docs/latest/server_admin/index.html)

1. 「Clients > Create client」で Client type に **SAML** を選び、**Client ID に SP エンティティID** を入力します。
2. Settings タブ:
   - Valid redirect URIs と Master SAML Processing URL: ACS URL
   - Name ID Format: `persistent`、Force Name ID Format: On
   - Force POST Binding: **On**
   - Sign assertions: **On** (必須)
3. Keys タブの **Client signature required** は、「AuthnRequest への署名」を設定した場合は On にして SP の証明書を
   取り込みます(sudo モードの再認証を使うなら推奨)。署名を設定しない場合は Off にします。
4. 「Client scopes > <Client ID>-dedicated > Add mapper」で User Property のマッパーを追加し、
   `email` / `firstName` / `lastName` を同じ SAML Attribute Name で出力します。
5. プラグインの設定:
   - IdP エンティティID: `https://<keycloak>/realms/<realm>`
   - IdP SSO URL: `https://<keycloak>/realms/<realm>/protocol/saml`
   - 証明書: `https://<keycloak>/realms/<realm>/protocol/saml/descriptor` の `X509Certificate`

### Google Workspace

参考: [カスタム SAML アプリの設定](https://knowledge.workspace.google.com/admin/apps/set-up-your-own-custom-saml-app)

1. 管理コンソールの「アプリ > ウェブアプリとモバイルアプリ > アプリを追加 > カスタム SAML アプリの追加」を開きます(特権管理者が必要)。
2. 表示される SSO の URL、エンティティ ID、証明書をプラグインに転記します。
3. ACS の URL(https 必須)とエンティティ ID に SP の値を入力します。
4. Name ID は既定でプライマリ メールです。属性マッピングで Primary email → `email`、
   First name → `firstName`、Last name → `lastName` を追加します。
5. 「ユーザー アクセス」でアプリをオンにします(反映に時間がかかることがあります)。

メールアドレスは変更・再利用される可能性があるため、識別子を NameID(メール)にする場合は運用に注意してください。

## トラブルシューティング

利用者には詳細を表示しません。原因は Redmine のログの `SAML response rejected` / `SAML login failed` を確認してください。

| ログ | 確認すること |
|---|---|
| Invalid Signature | 証明書 |
| Assertion ... is not signed | IdP のアサーション署名設定 |
| Doesn't match the issuer | IdP エンティティID (末尾の `/` を含めて一致) |
| Invalid Audience / received at ... instead of | SP エンティティID、ホスト名・プロトコル設定 |
| NotBefore / NotOnOrAfter | サーバー時刻、許容する時刻のずれ |
| no pending request matches InResponseTo | 10分以上経過、再送信、IdP 起点のログイン |

## セキュリティ上の仕組み

- アサーションの署名を必須とし、Issuer / Audience / Destination / Recipient / 有効期限を検証します。
- 署名されたアサーション内の `InResponseTo` が、発行した未使用のリクエストと一致する場合だけ受け付けます。
  リクエストは1回しか使えないため、同じ応答の再送は拒否されます。
- ACS への POST はクロスサイトのためセッションクッキー (SameSite=Lax) が送られません。
  ACS ではセッションに触れず、直後の同一サイトの画面で、ログインを開始したブラウザであることを確認してからログインします。
- ログイン時にセッションを作り直し、戻り先 URL は Redmine 本体の検証を通します。

## テスト

```sh
bundle exec rails redmine:plugins:migrate RAILS_ENV=test
bundle exec rails redmine:plugins:test NAME=redmine_auth_saml RAILS_ENV=test
```

テストは使い捨ての鍵で署名した SAML 応答を生成します。

## ライセンス

GNU General Public License version 2 またはそれ以降 (GPL-2.0-or-later)
