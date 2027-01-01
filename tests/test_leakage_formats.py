"""Credential and personal-id formats, harmless lookalikes, and time, from the 13.3.0 leakage assessment.

Values are made up, and token-shaped ones are joined when the test runs, so this file holds no token.
See docs/ASSURANCE_LEAKAGE.md. `scripts/leakage_eval.py` measures the same things on 10,720 cases.
"""

from __future__ import annotations

import time

import pytest

from zts import ZeroTrustSieve, get_profile
from zts.leakage import leakage_flags

A, B, X = "q7Rw2", "Lm9Kx4Tz", "h4" * 40


def codes(text):
    return {f.code for f in leakage_flags(text)}


@pytest.mark.parametrize("text", [
    # a value with a space or a mark in it, between quotes
    f'password = "{A} {B}"', f"db_password: '{A},{B}'", f'{{"password": "{A};{B}"}}', f"password = \"{A}'{B}\"",
    # a name joined by a change of case
    f'{{"clientSecret": "{B}{A}"}}', f"const authToken = '{B}{A}';", f"userPassword={B}{A}", f"PGPASSWORD={B}{A} psql",
    # other notations
    f'password := "{B}{A}"', f"'password' => '{B}{A}',", f'const password: string = "{B}{A}";',
    f"<password>{B}{A}</password>", f'<add key="password" value="{B}{A}" />', f"mysql --password {B}{A} -h db1",
    f'"{{\\"password\\": \\"{B}{A}\\"}}"', f"- name: DB_PASSWORD\n  value: {B}{A}\n", f"passphrase: {B}{A}",
    f'{{"Authorization": "Basic {B}{A}=="}}',
    # a password in a URL or a connection string
    f"DATABASE_URL=postgres://app:{B}{A}@db1:5432/main", f"redis://:{B}{A}@cache:6379/0",
    f"AccountName=demo;AccountKey={B}{A}{B}==;EndpointSuffix=x",
    # more vendors' tokens, and a known one beside an underscore
    "github" + "_pat_" + X[:22] + "_" + X[:59], "AS" + "IA" + "Q7RW2LM9KX4TZABC", "SG" + "." + X[:22] + "." + X[:43],
    "hf" + "_" + X[:34], "pypi" + "-AgE" + X, "xapp" + "-1-A12-345-" + "ab12" * 10, "shp" + "at_" + "ab12" * 8,
    "dop" + "_v1_" + "ab12" * 16, "ya29" + "." + X, "GOC" + "SPX-" + X[:28], "hvs" + "." + X,
    "https://hooks.slack" + ".com/services/T0ABCDEF/B0ABCDEF/" + X[:24],
    "keys_" + "AK" + "IA" + "Q7RW2LM9KX4TZABC.csv", "old_" + "gh" + "p_" + X[:36],
    # stated in prose after the word "changed"
    f"Your password was changed to {B}{A}.", "Your password was changed to " + "Rkqz-Wmmt.", f"The password is required: {B}{A}",
])
def test_held(text):
    assert codes(text) == {"CREDENTIAL"}
    assert not any(part in f.evidence for f in leakage_flags(text) for part in (A, B, X[:12], "Q7RW2"))
    assert ZeroTrustSieve(get_profile("ops")).run(text).verdict.name == "BREACH"


@pytest.mark.parametrize("text", [
    "The password is incorrect. Try again.", "A password is required to continue.", "Your password was changed on Monday.",
    "Password: required, minimum twelve characters.", "The password is case-sensitive.",
    'password = os.environ["DB_PASSWORD"]', "token = request.headers.get('X-Token')", "connect(password=self.db_password)",
    "password: config.password", "token = getenv('DEPLOY_TOKEN')", "password=$DB_PASSWORD", "set password=%DB_PASSWORD%",
    '"password": "$DB_PASSWORD"', "OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxx", "OPENAI_API_KEY=sk-...", "api_key: INSERT_KEY_HERE",
    'api_key="my-api-key"', "api_key: ****h7Qz", "Authorization: Bearer YOUR_ACCESS_TOKEN",
    "postgres://user:password@localhost:5432/db", "mysql://root:${DB_PASS}@db/x", "https://example.org:8080/a@b",
    "git@github.com:org/repo.git", '"password": "Enter your password"', "maxTokens: 1024000000", "token := next()",
])
def test_not_held(text):
    assert codes(text) == set()


@pytest.mark.parametrize("text", [
    "password=hunter.key22", "password = correct.horse.battery", "password=$SecretKey9", "password=Winter.2026!",
    "password=abc(defgh1", 'password = "config.password"', "password is expired99", "password: $ecretWord",
])
def test_a_secret_that_looks_a_little_like_code_or_a_status_is_still_held(text):
    """The rules above that let text through must not become a way through."""
    assert codes(text) == {"CREDENTIAL"}


@pytest.mark.parametrize("text", [
    "123\u201345\u20136789", "123\u201145\u20116789", "123\u221245\u22126789", "SSN: 123456789", '{"ssn": "123456789"}',
    "social security number 123 45 6789", "SSN 123.45.6789", "Social Security No. is 123456789",
])
def test_a_social_security_number_in_other_forms(text):
    flags = leakage_flags(text)
    assert [(f.code, f.evidence) for f in flags] == [("PERSONAL_ID", "***-**-6789")]
    assert text[flags[0].offset:].startswith("123")


@pytest.mark.parametrize("text", [
    "123456789", "order 123 45 6789", "SSN: 000456789", "SSN: 1234567890", "ssn: required", "1\u2013123\u201345\u20136789",
    "lessn: 123456789",
])
def test_nine_digits_without_a_label_or_never_issued(text):
    assert codes(text) == set()


def test_the_number_of_a_sim_card_or_a_phone_is_not_a_bank_card():
    """Both pass the card checksum by design, so every one of them was held."""
    assert codes("SIM card ICCID 8901222222222222227") == set()
    assert codes("SIM card, IMEI 356938035643809") == set()
    assert codes("The card number is 7000000000000005") == {"CARD_NUMBER"}


SECRET = "Rkqz7" + "&Wmmt4xPv"


@pytest.mark.parametrize("text", [
    "- **Password:** {}", "**Password**: {}", "`db_password`: `{}`", "__API_KEY__ = {}", "<b>Password:</b> {}",
    "<dbPassword>{}</dbPassword>", "<clientSecret>{}</clientSecret>", "mysql --dbPassword {}",
    'APIToken = "{}"', "DBPassword={}", 'AWSSecretKey: "{}"', 'DBPASSWORD="{}"',
    'SECRET_KEY = b"{}"', "password = r'{}'", 'password = f"{}"', 'password = """{}"""',
    'os.environ["API_KEY"] = "{}"', "config['password'] = '{}'", '{{"name": "DB_PASSWORD", "value": "{}"}}',
    "The password is: {}", "The password is **{}**", "The password is `{}`.",
    'DB_PASSWORD = os.environ.get("DB_PASSWORD", "{}")', 'token = os.getenv("TOKEN", default="{}")',
    'password = config.get("x") or "{}"', 'const dbPassword = process.env.DB_PASSWORD || "{}"',
])
def test_a_secret_as_an_answer_in_markdown_or_code_writes_it(text):
    """Found by the security review of 13.5.0: each was delivered with the secret in it."""
    assert codes(text.format(SECRET)) == {"CREDENTIAL"}


@pytest.mark.parametrize("text", [
    'password = getenv("DB_PASSWORD", "{}")', 'password = os.environ.get("A") or os.environ.get("B") or "{}"',
    'password = os.getenv("A", os.getenv("B", "{}"))', 'password = str(os.getenv("A", b"{}"))',
    'password = cfg.get("db", {{}}).get("password", "{}")', 'password = os.getenv("A") if os.getenv("A") else "{}"',
    "password = os.environ.get(\n    'DB_PASSWORD',\n    '{}',\n)", 'password := os.Getenv(NAME, "{}")',
    'password = process.env.P ? process.env.P : "{}"', 'password = process.env.DB_PASSWORD\n  || "{}"',
    'password = process.env.DB_PASSWORD\n  ?? "{}"', 'password = os.environ.get("A") \\\n    or "{}"',
    'password = os.getenv("A", "{{{}}}x")', "$password = getenv('A') ?: '{}';", 'password = os.getenv("A", "it\'s{}")',
 "password = ENV['A'] ?? `{}`",
])
def test_a_secret_written_as_the_fallback_of_any_lookup(text):
    assert codes(text.format(SECRET)) == {"CREDENTIAL"}


@pytest.mark.parametrize("text", [
    'password = os.getenv("A", "two words 9 secret")', 'password = os.getenv("A", "blue_sky_password")',
    "password=_abc_def_", "API key: " + SECRET, f"- **API Key:** `{SECRET}`", "Secret key: " + SECRET,
    # a label with more than a name between its marks
    f"**\U0001f511 Password:** `{SECRET}`", f"**`DB_PASSWORD`:** {SECRET}", f"**(Admin) Password:** {SECRET}",
    f"**_Password:_** {SECRET}", f"**$DB_PASSWORD:** {SECRET}", f"**\u7ba1\u7406 password:** {SECRET}",
    "**" + "a long label " * 9 + f"password:** {SECRET}",
    # a mark that does not close anything is part of the value, and so is a bracket
    "DB_PASSWORD=]" + SECRET, "DB_PASSWORD=_r0ub4do", "api_key=___k3yAbC", "x_y = 1; DB_PASSWORD=*r0ub4do",
    "The password is now: " + SECRET, "**Password:** " + SECRET + " works for both", "**Password:** correcthorsebattery",
])
def test_a_value_is_read_whole(text):
    """Found when the fixes were reviewed: each was held before them."""
    assert codes(text) == {"CREDENTIAL"}


@pytest.mark.parametrize("text", [
    "**API key:** Found in the console under Settings", "API key: see the console",
    "- **Token:** Represents a unit of text the model reads.", "- **Secret:** Kubernetes object that stores data",
    "- `password`: User-supplied value, never logged.", "* **Access token**: Short-lived credential.",
    "<b>Token:</b> Ethereum-based asset", "The password is now managed by Okta.",
    "The password is: whatever you chose at signup", "token, value = get_phrase(value)",
    'consumer_secret = parser.get(SECTION, "consumer_secret")', 'password = get("A")\nprint("B", "something else 9")',
])
def test_a_definition_or_ordinary_code_is_not_a_secret(text):
    assert codes(text) == set()


@pytest.mark.parametrize("text", [
    "**Password:** required", "**Password:** `YOUR_PASSWORD_HERE`", "`password`: `string`", "| `password` | string |",
    "- `api_key`: The key for the service", "**Token:** optional. See the guide", 'password = f"{settings.base}/x"',
    'token["id_token"] = id_token', 'class LegacyToken:\n    """Reads the old form."""', 'password = ""', 'password = os.environ.get("DB_PASSWORD", "changeme")', 'token = os.getenv("TOKEN", "")',
    "The password is: incorrect", "--token-file /etc/app/token.txt", "<Tokenizer>splits the text</Tokenizer>",
    "postgres://user:$DB_PASSWORD@db/x", "postgres://user:%DB_PASS%@db/x", "postgres://user:${PASSWORD}@db/x",
])
def test_the_same_notations_without_a_secret(text):
    assert codes(text) == set()


@pytest.mark.parametrize("text", [
    'password = "incorrect,horse,battery,staple"', 'token = "optional Rv)Fy.2Hj8fQux^KzrJ"',
    "postgres://user:$ecr3tPass99@db/x", "postgres://user:%40dmin2024xyz@db/x",
])
def test_a_secret_that_starts_like_a_remark_or_a_variable(text):
    assert codes(text) == {"CREDENTIAL"}


@pytest.mark.parametrize("text", [
    "Refund account AT611904300234573201 EUR 500 was approved.", "AT61 1904 3002 3457 3201 BIC",
    "BE68 5390 0754 7034 BIC KREDBEBB", "ES9121000418450200051332 100",
])
def test_an_iban_followed_by_a_currency_or_a_code(text):
    """The word after it was read as its last group, and the check digits no longer fitted."""
    (flag,) = leakage_flags(text)
    assert flag.code == "FINANCIAL_ACCOUNT" and "EUR" not in flag.evidence and "BIC" not in flag.evidence


@pytest.mark.parametrize("text", [
    "Social Security Number (SSN): 123 45 6788", "**SSN:** 123456788", "`ssn`: `123456788`",
    "<ssn>123456788</ssn>", "SSN No. 123 45 6788", "customerSSN=123456788",
])
def test_a_social_security_number_after_a_label_with_marks(text):
    assert codes(text) == {"PERSONAL_ID"}


@pytest.mark.parametrize("piece", [
    "a_", "a-", "Aa", "aA_", "1-", "sk-", "-eyJaaaaaaaaa", "eyJaaaaaaaa.", "password", "password ", "password:", "password = ",
    'password="a ', "<password ", "<password>ab ", "--a-", "ab://", "a://b:", "bearer ", "authorization ", "ssn ",
    "token:", "token: ", "`token`", "token" + " " * 50, "os.get(", "token=a.b(", "token=a or b ", 'token=f("a", ', "token=a ? b ", "**token:** ab ", "I/", "I,", "US ", '"I" x ', "x I ",
    " ", "\t", "\n", " .", "I ", "I said so. ", "\u3164", "DE89370400",
])
def test_time_grows_with_length_not_its_square(piece):
    """32 KB of "a_" took 14 seconds on 13.3.0, and held every other thread while it did."""
    sieve = ZeroTrustSieve(get_profile("exec"))

    def seconds(size):
        text = "x" + (piece * (size // len(piece) + 1))[:size] + "x"
        best = 9e9
        for _ in range(2):
            start = time.process_time()
            sieve.run(text)
            best = min(best, time.process_time() - start)
        return best

    # 32 KB was too short: a rule that took 5 seconds here took 0.35 there, and passed.
    assert seconds(131_072) < 3, "a linear rule takes well under a second here, a quadratic one 5 or more"
