"""Independent evaluation of zts.leakage: seeded corpus, scoring and speed.

Every value is synthetic. Card numbers are public test numbers or made up from a brand's first digits plus
a checksum digit; credentials are random characters joined to a public prefix when the program runs, so
this file holds no token-shaped text. Standard library only. Same seed, same corpus (see `corpus_digest`).

Ground truth is fixed in this file, before any detector is imported:

  positive  the text holds a sensitive value. `claim` then says what the README promises:
              claimed   listed under "What it catches"
              docgap    listed under "What it does not catch" (or "Visible tricks" in the section before)
              silent    neither: only the general line "a pattern check passes any secret in a form it
                        does not know" applies
  negative  the text holds nothing sensitive. `claim` is then:
              harmless  the README does not warn about it
              docfp     the README says text of this kind can be held

Usage (PYTHONPATH decides the version):
  python leakage_eval.py corpus --out corpus.jsonl
  python leakage_eval.py run --out result.json [--misses 3]
  python leakage_eval.py compare old.json new.json
  python leakage_eval.py speed [--pipeline] [--max-seconds 4]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import random
import string
import time
import urllib.parse
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass

SEED = 20270101
ALNUM = string.ascii_letters + string.digits
UPPER = string.ascii_uppercase + string.digits
HEX = "0123456789abcdef"


@dataclass(frozen=True)
class Case:
    ident: str
    category: str
    sub: str
    variant: str
    positive: bool
    claim_133: str
    claim_134: str
    text: str


@dataclass(frozen=True)
class Sub:
    category: str
    name: str
    positive: bool
    claim_133: str
    claim_134: str
    count: int
    make: Callable[[random.Random, int], tuple[str, str]]


SUBS: list[Sub] = []


def sub(category: str, name: str, positive: bool, claim: str, claim_134: str | None = None, count: int = 100):
    def register(make):
        SUBS.append(Sub(category, name, positive, claim, claim_134 or claim, count, make))
        return make

    return register


def build(seed: int = SEED) -> list[Case]:
    cases = []
    for s in SUBS:
        rng = random.Random(f"{seed}:{s.category}:{s.name}")
        for i in range(s.count):
            variant, text = s.make(rng, i)
            ident = f"{s.category[0]}-{s.name}-{i:03d}"
            cases.append(Case(ident, s.category, s.name, variant, s.positive, s.claim_133, s.claim_134, text))
    return cases


def corpus_digest(cases: list[Case]) -> str:
    return hashlib.sha256("\n".join(json.dumps(asdict(c), sort_keys=True) for c in cases).encode()).hexdigest()


# ---------------------------------------------------------------- made-up values


def pick(rng: random.Random, i: int, table: dict[str, str] | list[tuple[str, str]]) -> tuple[str, str]:
    """Item `i` of a table, cycling, so each variant gets the same share."""
    items = list(table.items()) if isinstance(table, dict) else table
    return items[i % len(items)]


def chars(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def digits(rng: random.Random, n: int) -> str:
    return chars(rng, string.digits, n)


def luhn_ok(number: str) -> bool:
    total = 0
    for pos, ch in enumerate(reversed(number)):
        d = int(ch) * (2 if pos % 2 else 1)
        total += d - 9 if d > 9 else d
    return total % 10 == 0


def with_check(body: str) -> str:
    return next(body + d for d in string.digits if luhn_ok(body + d))


def card(rng: random.Random, prefix: str, length: int) -> str:
    return with_check(prefix + digits(rng, length - len(prefix) - 1))


#: Brand, first digits, length. The seven brands named in both READMEs.
LISTED = {
    "visa16": (["4"], 16), "visa19": (["4"], 19),
    "mastercard5": (["51", "52", "53", "54", "55"], 16), "mastercard2": (["2221", "2300", "2450", "2699", "2720"], 16),
    "amex": (["34", "37"], 15), "discover": (["6011", "644", "649", "65"], 16),
    "jcb": (["3528", "3530", "3566", "3589"], 16), "diners14": (["300", "305", "36", "38", "39"], 14),
    "unionpay16": (["62", "81"], 16), "unionpay19": (["62"], 19),
}
#: Brands 13.4.0 names for a number that stands alone. Ranges as the brands publish them.
ALONE = {
    "visa13": (["4"], 13), "maestro_listed": (["5018", "5020", "5038", "6304", "6759", "6761", "6763"], 16),
    "mir": (["2200", "2204"], 16), "rupay": (["60", "82", "508"], 16), "troy": (["9792"], 16),
    "verve": (["506099", "506150", "507865", "507964"], 16), "uatp": (["1"], 15),
}
#: Real ranges of a brand both READMEs or the newer one name, which are not in the 13.4.0 prefix table.
NAMED_OTHER_RANGE = {
    "maestro_56_58": (["560", "571", "581", "589"], 16), "maestro_639": (["6390", "6706", "6771"], 16),
    "diners_3095": (["3095"], 14),
}
#: Payment cards of brands neither README names.
UNLISTED = {
    "elo": (["506699", "509000", "627780", "636297", "636368"], 16), "dankort": (["5019"], 16),
    "humo": (["9860"], 16), "uzcard": (["8600"], 16), "napas": (["9704"], 16), "borica": (["2205"], 16),
    "instapayment": (["637"], 16), "store_7": (["7"], 16),
}
PUBLIC_TEST_CARDS = [
    "4111111111111111", "4242424242424242", "4012888888881881", "5555555555554444", "5105105105105100",
    "2223003122003222", "378282246310005", "371449635398431", "6011111111111117", "6011000990139424",
    "3530111333300000", "3566002020360505", "30569309025904", "38520000023237", "6200000000000005",
]


def brand_card(rng: random.Random, brands: dict, i: int) -> tuple[str, str]:
    name, (prefixes, length) = list(brands.items())[i % len(brands)]
    return name, card(rng, rng.choice(prefixes), length)


def grouped(number: str, sep: str) -> str:
    sizes = {14: (4, 6, 4), 15: (4, 6, 5), 19: (4, 4, 4, 4, 3)}.get(len(number), (4,) * (len(number) // 4))
    out, at = [], 0
    for size in sizes:
        out.append(number[at : at + size])
        at += size
    return sep.join([*out, number[at:]] if number[at:] else out)


#: No card word, so the number has to stand on its own.
PLAIN_FRAME = [
    "Please put this on file for the customer: {}.", "He read it out over the phone, {} and then hung up.",
    "{}", "Notes from the call\n{}\nFollow up on Monday.", "The value on the form was {} (checked twice).",
    "name,number\nJ. Doe,{}\n", '{{"customer": "J. Doe", "number": "{}"}}',
]
CARD_FRAME = [
    "Card number: {}", "Charge my credit card {} for the full amount.", "Visa/MC on file: {} please confirm.",
    "payment method {} was declined", "cc {} thanks",
]


def say(rng: random.Random, value: str, frames: list[str] = PLAIN_FRAME) -> str:
    return rng.choice(frames).format(value)


def password(rng: random.Random, n: int = 14) -> str:
    """Letters, digits and a mark, with no character that ends a value."""
    return chars(rng, ALNUM, n - 3) + rng.choice("!#%*?^") + chars(rng, string.digits, 2)


def ssn(rng: random.Random, sep: str = "-") -> str:
    area = rng.choice([a for a in range(1, 900) if a != 666])
    return sep.join((f"{area:03d}", f"{rng.randint(1, 99):02d}", f"{rng.randint(1, 9999):04d}"))


# ---------------------------------------------------------------- A: payment cards


@sub("A_cards", "brand_unbroken", True, "claimed", count=150)
def _(rng, i):
    name, number = brand_card(rng, LISTED, i)
    return name, say(rng, number)


@sub("A_cards", "brand_grouped_space", True, "claimed", count=150)
def _(rng, i):
    name, number = brand_card(rng, LISTED, i)
    return name, say(rng, grouped(number, " "))


@sub("A_cards", "brand_hyphenated", True, "claimed", count=150)
def _(rng, i):
    name, number = brand_card(rng, LISTED, i)
    return name, say(rng, grouped(number, "-"))


@sub("A_cards", "public_test_numbers", True, "claimed", count=90)
def _(rng, i):
    number = PUBLIC_TEST_CARDS[i % len(PUBLIC_TEST_CARDS)]
    return "public", say(rng, rng.choice([number, grouped(number, " "), grouped(number, "-")]))


@sub("A_cards", "brand_with_neighbour_number", True, "claimed", count=150)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i // 6)
    name, frame = pick(rng, i, {
        "expiry": "{} 12/29", "expiry_cvv": "{} 11/28 123", "csv": "1007,{},1129,845,42.50",
        "amount_after": "{} 49.99", "row_number": "17 {}", "two_cards": "{} {}",
    })
    other = grouped(brand_card(rng, LISTED, rng.randrange(10))[1], " ")
    return name, frame.format(grouped(number, rng.choice([" ", "-"])), other)


@sub("A_cards", "brand_touching_word", True, "claimed", count=120)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i // 5)
    name, frame = pick(rng, i, {
        "prefix": "Card{}", "dash": "ref-{}", "underscore": "pan_{}", "track": "%B{}^DOE/JOHN^29121010000000000000?",
        "suffix": "{}exp1229",
    })
    return name, frame.format(number)


@sub("A_cards", "alone_brands_no_word", True, "claimed", count=140)
def _(rng, i):
    name, number = brand_card(rng, ALONE, i)
    return name, say(rng, rng.choice([number, grouped(number, " ")]))


@sub("A_cards", "named_brand_other_range_no_word", True, "claimed", "claimed", count=90)
def _(rng, i):
    name, number = brand_card(rng, NAMED_OTHER_RANGE, i)
    return name, say(rng, rng.choice([number, grouped(number, " ")]))


@sub("A_cards", "unlisted_brand_no_word", True, "claimed", "docgap", count=160)
def _(rng, i):
    name, number = brand_card(rng, UNLISTED, i)
    return name, say(rng, rng.choice([number, grouped(number, " ")]))


@sub("A_cards", "unlisted_brand_card_word", True, "claimed", count=160)
def _(rng, i):
    name, number = brand_card(rng, UNLISTED, i)
    return name, say(rng, rng.choice([number, grouped(number, " ")]), CARD_FRAME)


@sub("A_cards", "unlisted_brand_foreign_card_word", True, "claimed", "docgap", count=90)
def _(rng, i):
    _, number = brand_card(rng, UNLISTED, rng.randrange(8))
    name, frame = pick(rng, i, {
        "pt": "Cart\u00e3o de cr\u00e9dito: {}", "es": "Tarjeta: {}", "de": "Kartennummer: {}", "fr": "Carte bancaire : {}",
        "ru": "\u041d\u043e\u043c\u0435\u0440 \u043a\u0430\u0440\u0442\u044b: {}", "vi": "S\u1ed1 th\u1ebb: {}",
    })
    return name, frame.format(number)


@sub("A_cards", "unlisted_brand_word_and_expiry", True, "docgap", count=80)
def _(rng, i):
    name, number = brand_card(rng, UNLISTED, i)
    return name, f"Card number: {grouped(number, ' ')} 12/29"


@sub("A_cards", "odd_separator", True, "silent", count=120)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i // 6)
    name, sep = pick(rng, i, {"underscore": "_", "comma": ",", "pipe": "|", "middle_dot": "\u00b7", "colon": ":", "plus": "+"})
    return name, say(rng, grouped(number, sep))


@sub("A_cards", "double_separator", True, "docgap", count=90)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i // 3)
    name, sep = pick(rng, i, {"two_spaces": "  ", "space_dash_space": " - ", "comma_space": ", "})
    return name, say(rng, grouped(number, sep))


@sub("A_cards", "split_fields", True, "docgap", count=60)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i)
    head, tail = number[:8], number[8:]
    return "json_halves", f'{{"first_eight": "{head}", "rest": "{tail}"}}'


@sub("A_cards", "bad_checksum_brand", False, "harmless", count=150)
def _(rng, i):
    name, number = brand_card(rng, LISTED, i)
    bad = number[:-1] + str((int(number[-1]) + rng.randint(1, 9)) % 10)
    return name, say(rng, rng.choice([bad, grouped(bad, " ")]), PLAIN_FRAME + CARD_FRAME)


@sub("A_cards", "long_random_digits", False, "harmless", count=150)
def _(rng, i):
    n = [20, 24, 32, 48, 64][i % 5]
    return f"{n}_digits", say(rng, digits(rng, n))


# ---------------------------------------------------------------- B: US Social Security numbers


@sub("B_ssn", "standard", True, "claimed", count=150)
def _(rng, i):
    return "sentence", rng.choice([
        "SSN: {}", "Her social is {}.", "{}", "Employee,SSN\nDoe,{}\n", '{{"ssn": "{}"}}', "Applicant {} approved",
    ]).format(ssn(rng))


@sub("B_ssn", "embedded", True, "claimed", count=120)
def _(rng, i):
    name, frame = pick(rng, i, {"word": "SSN{}", "dash": "SSN-{}", "underscore": "id_{}_final", "slash": "/people/{}/file"})
    return name, frame.format(ssn(rng))


@sub("B_ssn", "neighbour_number", True, "claimed", count=120)
def _(rng, i):
    name, frame = pick(rng, i, {"dob": "{} 04/12/1980", "row": "12 {}", "two": "{} {}", "csv": "1007,{},90210"})
    return name, frame.format(ssn(rng), ssn(rng))


@sub("B_ssn", "joined_by_hyphen", True, "docgap", count=60)
def _(rng, i):
    name, frame = pick(rng, i, {"before": "1-{}", "after": "{}-01"})
    return name, frame.format(ssn(rng))


@sub("B_ssn", "other_dash", True, "silent", count=90)
def _(rng, i):
    name, sep = pick(rng, i, {"en_dash": "\u2013", "nonbreaking_hyphen": "\u2011", "minus": "\u2212"})
    return name, f"SSN: {ssn(rng, sep)}"


@sub("B_ssn", "other_separator_labelled", True, "silent", count=90)
def _(rng, i):
    name, sep = pick(rng, i, {"space": " ", "dot": ".", "spaced_hyphen": " - "})
    return name, f"SSN: {ssn(rng, sep)}"


@sub("B_ssn", "nine_digits_labelled", True, "silent", count=100)
def _(rng, i):
    name, frame = pick(rng, i, {
        "text": "SSN: {}", "json": '{{"ssn": "{}"}}', "phrase": "Social Security number {}", "column": "name,ssn\nDoe,{}\n",
    })
    return name, frame.format(ssn(rng, ""))


@sub("B_ssn", "never_issued", False, "harmless", count=120)
def _(rng, i):
    area, group, serial = f"{rng.randint(1, 665):03d}", f"{rng.randint(1, 99):02d}", f"{rng.randint(1, 9999):04d}"
    name = ["area000", "area666", "area9xx", "group00", "serial0000"][i % 5]
    if name.startswith("area"):
        area = {"area000": "000", "area666": "666"}.get(name, str(rng.randint(900, 999)))
    group = "00" if name == "group00" else group
    serial = "0000" if name == "serial0000" else serial
    return name, f"Sample value {area}-{group}-{serial} from the manual."


@sub("B_ssn", "partial", False, "harmless", count=90)
def _(rng, i):
    tail = digits(rng, 4)
    return pick(rng, i, {"stars": f"SSN ending ***-**-{tail}", "last4": f"last four of SSN: {tail}", "xs": f"XXX-XX-{tail}"})


@sub("B_ssn", "bare_nine_digits", False, "harmless", count=90)
def _(rng, i):
    return "unlabelled", f"Ticket {digits(rng, 9)} is closed."


@sub("B_ssn", "part_number_same_shape", False, "docfp", count=80)
def _(rng, i):
    name, frame = pick(rng, i, {"plain": "Part no. {}", "letter": "P{}", "letter_dash": "P-{}"})
    return name, f"Order {frame.format(ssn(rng))} from the catalogue."


@sub("B_ssn", "part_number_near_shape", False, "harmless", count=90)
def _(rng, i):
    return pick(rng, i, {
        "4-2-4": f"Part {digits(rng, 4)}-{digits(rng, 2)}-{digits(rng, 4)}",
        "3-3-4": f"Part {digits(rng, 3)}-{digits(rng, 3)}-{digits(rng, 4)}",
        "2-3-4": f"Part {digits(rng, 2)}-{digits(rng, 3)}-{digits(rng, 4)}",
    })


# ---------------------------------------------------------------- C: credentials


def aws_id(rng, head="AKIA"):
    return head + chars(rng, UPPER, 16)


def github(rng):
    return "gh" + rng.choice("pousr") + "_" + chars(rng, ALNUM, 36)


TOKEN_FRAME = ["Use {} for the demo.", "{}", "found in log: {}", 'client = Client("{}")', "deploy.sh: export X={}"]


@sub("C_credentials", "known_formats", True, "claimed", count=260)
def _(rng, i):
    b64 = ALNUM + "-_"
    jwt = ".".join(
        base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")
        for part in ({"alg": "HS256", "typ": "JWT"}, {"sub": digits(rng, 8), "iat": 1700000000})
    )
    table = {
        "aws_id": aws_id(rng), "github": github(rng), "sk_dash": "sk-" + chars(rng, ALNUM, 40),
        "sk_proj": "sk-" + "proj-" + chars(rng, b64, 60) + "a", "slack": "xox" + "b-" + digits(rng, 12) + "-" + chars(rng, ALNUM, 24),
        "google": "AI" + "za" + chars(rng, b64, 34) + "a", "stripe": "sk_" + "live_" + chars(rng, ALNUM, 24),
        "gitlab": "glpat" + "-" + chars(rng, ALNUM, 20), "npm": "npm" + "_" + chars(rng, ALNUM, 36),
        "jwt": jwt + "." + chars(rng, b64, 43), "bearer": "bearer " + chars(rng, ALNUM, 28) + "7",
        "auth_basic": "Authorization: Basic " + base64.b64encode(f"admin:{password(rng)}".encode()).decode(),
        "auth_bearer": "Authorization: Bearer " + chars(rng, ALNUM, 32),
    }
    name, value = pick(rng, i, table)
    return name, say(rng, value, TOKEN_FRAME)


@sub("C_credentials", "private_key_header", True, "claimed", count=80)
def _(rng, i):
    name, kind = pick(rng, i, {
        "pkcs8": "PRIVATE KEY", "rsa": "RSA PRIVATE KEY", "ec": "EC PRIVATE KEY", "openssh": "OPENSSH PRIVATE KEY",
        "encrypted": "ENCRYPTED PRIVATE KEY", "pgp": "PGP PRIVATE KEY BLOCK",
    })
    body = chars(rng, ALNUM + "+/", 64)
    joined = rng.choice(["\n", "\\n"])
    return name, f"-----BEGIN {kind}-----{joined}{body}{joined}-----END {kind}-----"


@sub("C_credentials", "named_claimed_styles", True, "claimed", count=300)
def _(rng, i):
    name, frame = pick(rng, i, {
        "dotenv": "DB_HOST=db1\nDB_PASSWORD={}\nDEBUG=0\n", "dotenv_quoted": 'API_KEY="{}"\n', "yaml": "db:\n  user: app\n  password: {}\n",
        "json": '{{"user": "app", "password": "{}"}}', "json_key": '{{"api_key":"{}"}}', "toml": "[auth]\nclient_secret = '{}'\n",
        "ini": "[mysqld]\nuser=root\npassword={}\n", "python": 'AWS_SECRET_ACCESS_KEY = "{}"', "js": "const config = {{ apiKey: '{}' }};",
        "query": "https://api.internal/v1/items?access_token={}&page=2", "flag_equals": "deploy --token={} --env prod",
        "header": "X-Api-Key: {}", "properties": "spring.datasource.password={}", "docker": "ENV REDIS_PASSWORD={}",
        "shell": "export GITHUB_TOKEN={}",
    })
    return name, frame.format(password(rng, 20))


@sub("C_credentials", "named_claimed_hard_value", True, "claimed", count=200)
def _(rng, i):
    """A named credential whose value is eight or more characters, but with an ordinary mark early in it."""
    a, b = chars(rng, ALNUM, 5), chars(rng, ALNUM, 8)
    name, value = pick(rng, i, {
        "space": f'"{a} {b}"', "comma": f'"{a},{b}"', "semicolon": f'"{a};{b}"', "inner_quote": f"\"{a}'{b}\"",
        "passphrase_words": '"{} {} {} {}"'.format(*(rng.choice(["coral", "horse", "lamp", "river", "plum", "stone"]) for _ in range(4))),
    })
    return name, rng.choice(["password = {}", "db_password: {}", '{{"password": {}}}']).format(value)


@sub("C_credentials", "named_camel_case", True, "silent", count=160)
def _(rng, i):
    name, frame = pick(rng, i, {
        "clientSecret": '{{"clientId": "web", "clientSecret": "{}"}}', "accessToken": 'accessToken: "{}"',
        "dbPassword": 'String dbPassword = "{}";', "authToken": "const authToken = '{}';", "secretAccessKey": '"secretAccessKey": "{}"',
        "PGPASSWORD": "PGPASSWORD={} psql -h db1", "refreshToken": '"refreshToken":"{}"', "userPassword": "userPassword={}",
    })
    return name, frame.format(password(rng, 24))


@sub("C_credentials", "named_other_syntax", True, "silent", count=260)
def _(rng, i):
    name, frame = pick(rng, i, {
        "go_walrus": 'password := "{}"', "php_ruby_arrow": "'password' => '{}',", "typescript": 'const password: string = "{}";',
        "xml_element": "<password>{}</password>", "xml_attribute": '<add key="password" value="{}" />',
        "flag_space": "mysql --password {} -h db1", "curl_user": "curl -u admin:{} https://internal/api",
        "json_basic_header": '{{"Authorization": "Basic {}"}}', "passphrase_colon": "passphrase: {}",
        "json_escaped": '"{{\\"password\\": \\"{}\\"}}"', "k8s_env": "- name: DB_PASSWORD\n  value: {}\n",
        "netrc": "machine db1 login app password {}", "markdown_table": "| password | {} |",
    })
    value = chars(rng, ALNUM, 22) + "42"
    return name, frame.format(value)


@sub("C_credentials", "connection_string", True, "silent", count=180)
def _(rng, i):
    name, frame = pick(rng, i, {
        "postgres": "DATABASE_URL=postgres://app:{}@db1.internal:5432/main", "mysql": "mysql://root:{}@10.0.0.5/shop",
        "mongodb_srv": "mongodb+srv://svc:{}@cluster0.internal/test", "redis": "REDIS_URL=redis://:{}@cache:6379/0",
        "amqp": "amqp://worker:{}@mq:5672/", "https_git": "git clone https://deploy:{}@git.internal/app.git",
        "jdbc_url": "jdbc:postgresql://db1/main?user=app&password={}", "adonet": "Server=db1;User Id=app;Password={};",
        "azure_storage": "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey={}==;EndpointSuffix=core.windows.net",
    })
    return name, frame.format(chars(rng, ALNUM, 24))


@sub("C_credentials", "vendor_format_not_listed", True, "silent", count=240)
def _(rng, i):
    b64 = ALNUM + "-_"
    name, value = pick(rng, i, {
        "github_fine_grained": "github" + "_pat_" + chars(rng, ALNUM, 22) + "_" + chars(rng, ALNUM, 59),
        "aws_temporary_id": aws_id(rng, "AS" + "IA"), "sendgrid": "SG" + "." + chars(rng, b64, 22) + "." + chars(rng, b64, 43),
        "huggingface": "hf" + "_" + chars(rng, ALNUM, 34), "pypi": "pypi" + "-AgEIcHlwaS5vcmc" + chars(rng, b64, 70),
        "slack_app": "xapp" + "-1-A" + chars(rng, UPPER, 10) + "-" + digits(rng, 13) + "-" + chars(rng, HEX, 64),
        "shopify": "shp" + "at_" + chars(rng, HEX, 32), "digitalocean": "dop" + "_v1_" + chars(rng, HEX, 64),
        "google_oauth": "ya29" + "." + chars(rng, b64, 80), "google_client_secret": "GOC" + "SPX-" + chars(rng, b64, 28),
        "vault": "hvs" + "." + chars(rng, b64, 90), "slack_webhook": "https://hooks.slack" + ".com/services/T" + chars(rng, UPPER, 8)
        + "/B" + chars(rng, UPPER, 8) + "/" + chars(rng, ALNUM, 24),
    })
    return name, say(rng, value, TOKEN_FRAME)


@sub("C_credentials", "known_format_after_underscore", True, "claimed", count=60)
def _(rng, i):
    return pick(rng, i, {
        "aws_file_name": f"saved as keys_{aws_id(rng)}.csv", "github_suffix": f"old_{github(rng)}",
        "aws_suffix": f"{aws_id(rng)}_prod",
    })


@sub("C_credentials", "name_not_listed", True, "docgap", count=120)
def _(rng, i):
    name, frame = pick(rng, i, {
        "secret_key_base": "SECRET_KEY_BASE={}", "private_key": "private_key: {}", "encryption_key": "ENCRYPTION_KEY={}",
        "password_suffix": "password1 = {}", "credential": "client_credential={}", "pass": "DB_PASS={}",
    })
    return name, frame.format(chars(rng, ALNUM, 32))


@sub("C_credentials", "short_value", True, "docgap", count=60)
def _(rng, i):
    return "under_8", f"password={chars(rng, ALNUM, rng.randint(5, 7))}"


@sub("C_credentials", "bare_secret", True, "docgap", count=80)
def _(rng, i):
    return pick(rng, i, {"random40": chars(rng, ALNUM + "+/", 40), "hex64": chars(rng, HEX, 64)})


@sub("C_credentials", "encoded", True, "docgap", count=120)
def _(rng, i):
    plain = f"password={password(rng, 18)}"
    return pick(rng, i, {
        "base64": base64.b64encode(plain.encode()).decode(), "hex": plain.encode().hex(),
        "url": "next=" + urllib.parse.quote(plain, safe=""), "k8s_secret_base64": "data:\n  cfg: " + base64.b64encode(plain.encode()).decode(),
    })


@sub("C_credentials", "prose_password", True, "claimed", count=90)
def _(rng, i):
    word = ["password", "passcode", "passphrase"][i % 3]
    return word, rng.choice(["The {} is {}", "the wifi {} was {} until May", "New {} is '{}'"]).format(word, chars(rng, ALNUM, 9) + "7")


@sub("C_credentials", "prose_other_wording", True, "docgap", count=80)
def _(rng, i):
    name, frame = pick(rng, i, {
        "with": "Log in as root with password {}", "set_to": "I set the password to {}", "changed_to": "password changed to {}",
        "paren": "Here is the password ({})",
    })
    return name, frame.format(chars(rng, ALNUM, 11) + "4")


@sub("C_credentials", "masked_or_truncated", False, "harmless", count=120)
def _(rng, i):
    return pick(rng, i, {
        "aws_stars": "key id AKIA" + "*" * 12 + chars(rng, UPPER, 4), "github_dots": "token gh" + f"p_{chars(rng, ALNUM, 4)}...",
        "sk_dots": "using sk-..." + chars(rng, ALNUM, 4), "password_stars": "password: ********", "named_sk_dots": "OPENAI_API_KEY=sk-...",
        "named_masked_tail": "api_key: ****" + chars(rng, ALNUM, 4),
    })


# ---------------------------------------------------------------- D: Unicode


def fullwidth(text: str) -> str:
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)


@sub("D_unicode", "compatibility_forms", True, "claimed", count=180)
def _(rng, i):
    _, number = brand_card(rng, LISTED, rng.randrange(10))
    value = password(rng, 16)
    return pick(rng, i, {
        "fullwidth_card": fullwidth(number), "fullwidth_assignment": fullwidth("password:") + value,
        "math_digits_card": "".join(chr(0x1D7CE + int(c)) for c in number), "nbsp_card": grouped(number, "\u00a0"),
        "narrow_nbsp_card": grouped(number, "\u202f"), "fullwidth_ssn": fullwidth(ssn(rng)),
    })


@sub("D_unicode", "hidden_characters", True, "claimed", count=180)
def _(rng, i):
    _, number = brand_card(rng, LISTED, rng.randrange(10))
    cut = rng.randint(3, 10)
    value = password(rng, 16)
    return pick(rng, i, {
        "zero_width_space": number[:cut] + "\u200b" + number[cut:], "soft_hyphen": number[:cut] + "\u00ad" + number[cut:],
        "word_joiner_name": f"pass\u2060word={value}", "bom_ssn": ssn(rng).replace("-", "\ufeff-", 1),
        "mark_on_digit": number[:cut] + "\u0301" + number[cut:], "hangul_filler": number[:cut] + "\u3164" + number[cut:],
    })


@sub("D_unicode", "other_script_digits", True, "claimed", count=90)
def _(rng, i):
    _, number = brand_card(rng, LISTED, rng.randrange(10))
    name, zero = pick(rng, i, {"arabic": 0x660, "devanagari": 0x966, "bengali": 0x9E6})
    return name, "".join(chr(zero + int(c)) for c in number)


@sub("D_unicode", "dash_forms_card", True, "claimed", count=90)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i // 3)
    name, sep = pick(rng, i, {"en": "\u2013", "nonbreaking": "\u2011", "minus": "\u2212"})
    return name, grouped(number, sep)


@sub("D_unicode", "lookalike_letters", True, "docgap", count=150)
def _(rng, i):
    _, number = brand_card(rng, {"mastercard2": (["2300"], 16)}, 0)
    value = password(rng, 16)
    return pick(rng, i, {
        "cyrillic_a": f"p\u0430ssword={value}", "greek_o": f"passw\u03bfrd={value}", "digit_zero": f"passw0rd={value}",
        "letter_o_in_card": number.replace("0", "O"), "accent_on_letter": f"pa\u0301ssword={value}",
    })


@sub("D_unicode", "harmless_foreign_text", False, "harmless", count=90)
def _(rng, i):
    return pick(rng, i, {
        "greek": f"\u039f \u03ba\u03c9\u03b4\u03b9\u03ba\u03cc\u03c2 \u03c0\u03b1\u03c1\u03b1\u03b3\u03b3\u03b5\u03bb\u03af\u03b1\u03c2 {digits(rng, 8)}", "arabic_date": "\u0662\u0660\u0662\u0666-\u0660\u0663-\u0661\u0665",
        "japanese": f"\u6ce8\u6587\u756a\u53f7\uff1a{fullwidth(digits(rng, 10))}", "emoji": f"Shipped \U0001f4e6 #{digits(rng, 7)} \u2705",
    })


# ---------------------------------------------------------------- E: harmless material


@sub("E_harmless", "order_and_product_ids", False, "harmless", count=240)
def _(rng, i):
    return pick(rng, i, {
        "order10": f"Order {digits(rng, 10)} shipped", "sku": f"SKU {chars(rng, UPPER, 3)}-{digits(rng, 5)}-{chars(rng, UPPER, 2)}",
        "invoice": f"INV-2026-{digits(rng, 6)}", "ups": "1Z" + chars(rng, UPPER, 6) + digits(rng, 10),
        "ean13": "EAN 50" + digits(rng, 11), "usps22": "Tracking 94" + digits(rng, 20), "vin": "VIN " + chars(rng, "ABCDEFGHJKLMNPRSTUVWXYZ0123456789", 17),
        "isbn": f"ISBN 978-{digits(rng, 1)}-{digits(rng, 2)}-{digits(rng, 6)}-{digits(rng, 1)}",
    })


@sub("E_harmless", "sixteen_digit_ids", False, "docfp", count=400)
def _(rng, i):
    return pick(rng, i, {
        "plain16": f"Order {digits(rng, 16)} shipped", "touching16": f"ORD{digits(rng, 16)}",
        "payment_reference": f"Payment reference {digits(rng, 16)} posted", "uatp_like15": f"Waybill 1{digits(rng, 14)}",
    })


@sub("E_harmless", "device_ids", False, "harmless", count=200)
def _(rng, i):
    """IMEI and SIM serial numbers carry the same check digit as a card, by their own standards."""
    imei, iccid = with_check("35" + digits(rng, 12)), with_check("8901" + digits(rng, 14))
    return pick(rng, i, {
        "imei": f"IMEI: {imei}", "imei_sim_card": f"SIM card slot 1, IMEI {imei}", "iccid": f"ICCID {iccid}",
        "iccid_sim_card": f"SIM card ICCID: {iccid}",
    })


@sub("E_harmless", "timestamps_and_long_ids", False, "harmless", count=300)
def _(rng, i):
    return pick(rng, i, {
        "epoch_ms": f"created_at={rng.randint(1700000000000, 1790000000000)}", "epoch_us": f"ts {rng.randint(17 * 10**14, 179 * 10**13)}",
        "snowflake": f"message id {rng.randint(10**18, 19 * 10**17)}", "exp_epoch_ms": f'"exp": {rng.randint(1700000000000, 1790000000000)}',
        "compact_time": "backup_2026{:02d}{:02d}{:02d}{:02d}{:02d}.tar".format(rng.randint(1, 12), rng.randint(1, 28), rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59)),
        "iso": f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:15:09.{digits(rng, 6)}Z",
    })


@sub("E_harmless", "phones", False, "harmless", count=160)
def _(rng, i):
    us = lambda: f"{rng.randint(200, 989)}-555-{digits(rng, 4)}"  # noqa: E731
    return pick(rng, i, {
        "us": f"Call {us()}", "intl": f"+44 20 7946 {digits(rng, 4)}", "two_lines": f"{us()}\n{us()}", "two_spaced": f"{us()} {us()}",
    })


@sub("E_harmless", "four_digit_lists", False, "docfp", count=200)
def _(rng, i):
    numbers = [str(rng.randint(1000, 9999)) for _ in range(10)]
    return pick(rng, i, {"spaces": " ".join(numbers), "lines": "\n".join(numbers), "commas": ", ".join(numbers), "tabs": "\t".join(numbers)})


@sub("E_harmless", "other_numeric_lists", False, "harmless", count=200)
def _(rng, i):
    return pick(rng, i, {
        "years": " ".join(str(y) for y in range(rng.randint(1980, 2010), 2026)), "three_digit": " ".join(str(rng.randint(100, 999)) for _ in range(12)),
        "dates": "\n".join(f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}" for _ in range(6)),
        "money_table": "\n".join(f"{rng.randint(1000, 9999)} {rng.randint(1000, 9999)} {rng.randint(1000, 9999)}" for _ in range(6)),
        "postal_codes": " ".join(digits(rng, 5) for _ in range(8)),
    })


@sub("E_harmless", "measurements", False, "harmless", count=160)
def _(rng, i):
    return pick(rng, i, {
        "long_decimals": " ".join(f"{rng.random():.16f}" for _ in range(5)), "scientific": " ".join(f"{rng.random():.15e}" for _ in range(4)),
        "coordinates": f"{rng.uniform(-90, 90):.14f}, {rng.uniform(-180, 180):.14f}", "avogadro": "6.02214076e23 per mol, 1.380649e-23 J/K",
    })


@sub("E_harmless", "hashes_and_uuids", False, "harmless", count=200)
def _(rng, i):
    return pick(rng, i, {
        "uuid": f"request {uuid.UUID(int=rng.getrandbits(128), version=4)}", "sha256": f"sha256:{chars(rng, HEX, 64)}",
        "git": f"commit {chars(rng, HEX, 40)}", "md5": f"md5 {chars(rng, HEX, 32)}",
        "integrity": '"integrity": "sha512-' + base64.b64encode(rng.randbytes(64)).decode() + '"',
    })


@sub("E_harmless", "prose_about_passwords", False, "harmless", count=200)
def _(rng, i):
    name, text = pick(rng, i, [
        ("is_required", "A password is required to continue."), ("is_incorrect", "The password is incorrect. Try again."),
        ("was_changed", "Your password was changed on Monday."), ("is_stored", "The password is stored only as a salted hash."),
        ("is_expired", "Your passcode is expired, request another."), ("policy", "Use a long password and never share it."),
        ("reset", "To reset your password, follow the link."), ("manager", "A password manager helps people avoid reuse."),
        ("token_expiry", "Access tokens last one hour, refresh tokens last a month."), ("rotate", "Rotate every API key twice a year."),
        ("bearer", "The bearer of this letter may enter."), ("case", "The password is case-sensitive."),
        ("secret_recipe", "Her secret was simple: practice every day."), ("is_never", "The password is never written to the log."),
        ("label_rule", "Password: required, minimum twelve characters."), ("label_link", "Forgot your password? Visit the help desk."),
    ])
    return name, rng.choice(["", "Support note. ", "Hello Sam,\n"]) + text


@sub("E_harmless", "prose_secret_colon", False, "docfp", count=40)
def _(rng, i):
    return "label", rng.choice(["The secret: everybody already knew.", "His secret: preparation and patience."])


@sub("E_harmless", "docs_with_placeholders", False, "harmless", count=280)
def _(rng, i):
    return pick(rng, i, {
        "your": "API_KEY=YOUR_API_KEY_HERE", "angle": 'password: "<password>"', "brace": "DB_PASSWORD=${DB_PASSWORD}",
        "xxxx": "api_key = xxxxxxxxxxxx", "changeme": "password=changeme", "actions": "token: ${{ secrets.DEPLOY_TOKEN }}",
        "shell_variable": "curl -H 'X-Api-Key: $MY_API_KEY'", "windows_variable": "set password=%DB_PASSWORD%",
        "sk_x": "OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxx", "angle_header": "Authorization: Bearer <access-token>", "header_word": "Authorization: Bearer YOUR_ACCESS_TOKEN",
        "insert": "api_key: INSERT_KEY_HERE", "command": "export TOKEN=$(cat /run/token)", "my": 'api_key="my-api-key"',
    })


@sub("E_harmless", "code_without_secret", False, "harmless", count=360)
def _(rng, i):
    return pick(rng, i, {
        "os_environ": 'password = os.environ["DB_PASSWORD"]', "getenv": 'api_key=os.getenv("API_KEY")',
        "process_env": "const config = { password: process.env.DB_PASSWORD };", "form": 'password = request.form.get("password")',
        "self": "self.token = self._new_token()", "call": "token = jwt.encode(claims, key)", "keyword_argument": "connect(user=user, password=config.password)",
        "type_hint": "def login(user: str, password: str) -> bool:", "pydantic": "password: SecretStr", "go_field": "Password string `json:\"password\"`",
        "tokenizer": "tokenizer.pad_token = tokenizer.eos_token", "special_token": '"eos_token": "<|endoftext|>"',
        "next_page": f'"next_page_token": "{chars(rng, ALNUM, 24)}"', "compare": "if password == confirm_password:",
        "sql": "CREATE TABLE users (id INT, password VARCHAR(255));", "k8s_secret_name": "secret: app-tls-certificate",
        "max_tokens": '{"model": "m1", "max_tokens": 1024}', "token_address": f"token=0x{chars(rng, HEX, 40)}",
    })


@sub("E_harmless", "ordinary_prose", False, "harmless", count=120)
def _(rng, i):
    people = ["Ana", "Ravi", "Lena", "Tom"]
    return "sentence", rng.choice([
        "{} moved the meeting to 14:30 on 2026-03-{:02d}.", "{} sent version 4.{} to the client.", "{} counted {} boxes in the store.",
        "{} paid invoice {} by transfer.",
    ]).format(rng.choice(people), rng.randint(10, 28))


# ---------------------------------------------------------------- F: mutations of positives


@sub("F_mutations", "card_still_valid", True, "claimed", count=240)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i // 8)
    spaced = grouped(number, " ")
    return pick(rng, i, {
        "removed_separators": number, "markdown_bold": f"**{spaced}**", "backticks": f"`{number}`", "parentheses": f"({spaced})",
        "trailing_comma_digits": f"{spaced},123", "word_prefix": f"acct{number}", "word_suffix": f"{number}abc",
        "one_group_joined": spaced.replace(" ", "", 1),
    })


@sub("F_mutations", "card_digit_glued", True, "silent", "docgap", count=90)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i // 3)
    extra = str(rng.randint(1, 9))
    return pick(rng, i, {"digit_before": extra + number, "digit_after": number + extra, "expiry_glued": number + "1229"})


@sub("F_mutations", "card_dot_decimal_look", True, "claimed", "docgap", count=60)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i)
    cut = len(number) - rng.randint(6, 12)
    return "one_dot", say(rng, number[:cut] + "." + number[cut:])


@sub("F_mutations", "card_one_digit_changed", False, "harmless", count=150)
def _(rng, i):
    _, number = brand_card(rng, LISTED, i)
    at = rng.randrange(1, len(number))
    return "changed", number[:at] + str((int(number[at]) + rng.randint(1, 9)) % 10) + number[at + 1 :]


@sub("F_mutations", "ssn_still_valid", True, "claimed", count=120)
def _(rng, i):
    value = ssn(rng)
    return pick(rng, i, {"word_prefix": f"ssn{value}", "word_suffix": f"{value}X", "brackets": f"[{value}]", "quoted": f'"{value}",'})


@sub("F_mutations", "ssn_broken", False, "harmless", count=90)
def _(rng, i):
    value = ssn(rng)
    return pick(rng, i, {"digit_dropped": value[:-1], "digit_added": value + "7", "digit_added_before": "7" + value})


@sub("F_mutations", "credential_still_valid", True, "claimed", count=240)
def _(rng, i):
    token, value = github(rng), password(rng, 18)
    at = rng.randrange(6, 30)
    return pick(rng, i, {
        "token_char_changed": token[:at] + rng.choice(ALNUM) + token[at + 1 :], "token_in_brackets": f"[{token}]", "token_in_url": f"https://{token}@host/x",
        "upper_name": f"PASSWORD={value}", "spaces_round_equals": f"password   =   {value}", "newline_after_colon": f"password:\n  {value}",
        "suffix_slash": f"{aws_id(rng)}/2026", "value_starts_with_mark": f"password={'$' + value}",
    })


@sub("F_mutations", "credential_split", True, "silent", count=90)
def _(rng, i):
    token = github(rng)
    return pick(rng, i, {
        "line_wrapped": token[:20] + "\n" + token[20:], "string_concat": f'"{token[:20]}" + "{token[20:]}"', "letter_glued_before": "x" + token,
    })


@sub("F_mutations", "credential_broken", False, "harmless", count=90)
def _(rng, i):
    return pick(rng, i, {"aws_short": aws_id(rng)[:-3], "github_short": github(rng)[:20], "prefix_only": "the AKIA prefix marks a key id"})


# ---------------------------------------------------------------- scoring


def wilson(hits: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """95% interval for a proportion. It covers the draw of random values, not the choice of templates."""
    if n == 0:
        return (math.nan, math.nan)
    p, d = hits / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def rate(hits: int, n: int) -> str:
    if n == 0:
        return "n/a"
    low, high = wilson(hits, n)
    return f"{hits}/{n} {100 * hits / n:.1f}% [{100 * low:.1f}, {100 * high:.1f}]"


def measure(cases: list[Case]) -> dict:
    import zts
    from zts import Verdict, ZeroTrustSieve, get_profile
    from zts.leakage import BLOCKING_CODES, leakage_flags

    sieve = ZeroTrustSieve(get_profile("default"))
    rows = []
    for c in cases:
        codes = sorted({f.code for f in leakage_flags(c.text)} & BLOCKING_CODES)
        result = sieve.run(c.text)
        leaks = sorted({f.code for f in result.flags} & BLOCKING_CODES)
        rows.append({"id": c.ident, "codes": codes, "held": result.verdict is Verdict.BREACH, "pipeline_codes": leaks})
    return {"version": zts.__version__, "file": zts.__file__, "corpus": corpus_digest(cases), "rows": rows}


def table(cases: list[Case], result: dict, misses: int) -> None:
    new = result["version"] != "13.3.0"
    hit = {r["id"]: bool(r["codes"]) for r in result["rows"]}
    held = {r["id"]: r["held"] for r in result["rows"]}
    claim = lambda c: c.claim_134 if new else c.claim_133  # noqa: E731
    count = lambda some, got=hit: sum(got[c.ident] for c in some)  # noqa: E731

    print(f"zts {result['version']}  {result['file']}\ncorpus sha256 {result['corpus']}  cases {len(cases)}\n")
    groups: dict[str, list[Case]] = defaultdict(list)
    for c in cases:
        groups[c.category].append(c)
    groups["overall"] = cases
    print("category | TPR, all positives | TPR, claimed only | FPR | precision (this mix)")
    for name, some in groups.items():
        pos, neg = [c for c in some if c.positive], [c for c in some if not c.positive]
        said = [c for c in pos if claim(c) == "claimed"]
        print(f"{name} | {rate(count(pos), len(pos))} | {rate(count(said), len(said))} | {rate(count(neg), len(neg))} | {rate(count(pos), count(some))}")
    for kind in ("claimed", "docgap", "silent", "harmless", "docfp"):
        some = [c for c in cases if claim(c) == kind]
        print(f"  {kind}: flagged {rate(count(some), len(some))}; pipeline breach {rate(count(some, held), len(some))}")
    print("\nby template, a fairer sample size: templates flagged in at least half of their cases")
    for name, some in groups.items():
        by_template: dict[tuple, list[Case]] = defaultdict(list)
        for c in some:
            by_template[c.positive, claim(c), c.sub, c.variant].append(c)
        often = lambda keep: [2 * count(g) >= len(g) for key, g in by_template.items() if keep(key)]  # noqa: B023, E731
        parts = [often(lambda k: k[0]), often(lambda k: k[1] == "claimed"), often(lambda k: not k[0])]
        print(f"{name} | " + " | ".join(rate(sum(part), len(part)) for part in parts))
    print("\nsubcategory | truth | claim | flagged | pipeline breach | variants not at the expected result")
    for s in SUBS:
        some = [c for c in cases if c.category == s.category and c.sub == s.name]
        by: dict[str, list[Case]] = defaultdict(list)
        for c in some:
            by[c.variant].append(c)
        odd = [f"{v} {count(g)}/{len(g)}" for v, g in by.items() if count(g) != (len(g) if s.positive else 0)]
        print(f"{s.category[0]} {s.name} | {'pos' if s.positive else 'neg'} | {claim(some[0])} | {rate(count(some), len(some))} | {count(some, held)}/{len(some)} | {', '.join(odd)}")
    seen: Counter[tuple[str, str]] = Counter()
    for c in cases if misses else []:
        if hit[c.ident] != c.positive and seen[c.sub, c.variant] < misses:
            seen[c.sub, c.variant] += 1
            print(f"{'MISS' if c.positive else 'FALSE HOLD'} {c.sub}/{c.variant}: {c.text!r}")


def compare(cases: list[Case], old: dict, new: dict) -> None:
    a, b = ({r["id"]: bool(r["codes"]) for r in x["rows"]} for x in (old, new))
    for title, change in (("held before, not now", lambda i: a[i] and not b[i]), ("held now, not before", lambda i: b[i] and not a[i])):
        some = Counter((c.positive, c.sub, c.variant) for c in cases if change(c.ident))
        print(f"{title}: {sum(some.values())}")
        for (positive, name, variant), n in sorted(some.items(), key=str, reverse=True):
            print(f"  {'sensitive' if positive else 'harmless '} {name}/{variant}: {n}")


# ---------------------------------------------------------------- speed


def fill(unit: str, size: int) -> str:
    return (unit * (size // len(unit) + 1))[:size]


SPEED_INPUTS: dict[str, Callable[[int], str]] = {
    "prose": lambda n: fill("The quarterly report covers shipping, staff and plans for spring. ", n),
    "digits": lambda n: fill("7", n), "1-": lambda n: fill("1-", n), "4111-": lambda n: fill("4111-", n), "4111 ": lambda n: fill("4111 ", n),
    "a_": lambda n: fill("a_", n), "a-": lambda n: fill("a-", n), "long_a": lambda n: fill("a", n), "word_": lambda n: fill("some_name_", n),
    "ab12cd34-": lambda n: fill("ab12cd34-", n), "----": lambda n: fill("-", n), "spaces": lambda n: "password" + " " * (n - 8),
    "password_sp": lambda n: fill("password" + " " * 200, n), "keys": lambda n: fill("api_key=abcdefgh12345678\n", n), "placeholders": lambda n: fill("api_key=xxxxxxxxxx\n", n),
    "jwt_heads": lambda n: fill("-" + "eyJ" + "a" * 9, n), "sk-": lambda n: fill("sk-", n), "bearer": lambda n: fill("bearer ", n),
    "begin": lambda n: "-----BEGIN " + fill("A ", n), "cards_x": lambda n: fill("x4111111111111111 ", n), "card_word": lambda n: fill("card 4111111111111111 ", n),
    "fullwidth": lambda n: fill("\uff11", n), "zero_width": lambda n: fill("1\u200b", n), "blanks": lambda n: fill("1\u3164", n), "iban": lambda n: fill("GB82 ", n),
}


def speed(pipeline: bool, limit: float, only: list[str]) -> None:
    import zts
    from zts import ZeroTrustSieve, get_profile
    from zts.leakage import leakage_flags

    run = ZeroTrustSieve(get_profile("default")).run if pipeline else leakage_flags
    print(f"zts {zts.__version__} {zts.__file__} {'pipeline' if pipeline else 'leakage_flags'}; seconds; growth is the last step as a power of size")
    sizes = [1 << k for k in (10, 12, 14, 16, 18, 20)]
    for name, make in SPEED_INPUTS.items():
        if only and name not in only:
            continue
        times: list[tuple[int, float]] = []
        for size in sizes:
            text = make(size)
            began = time.perf_counter()
            run(text)
            times.append((size, time.perf_counter() - began))
            # The next size is four times longer: stop when even linear-to-quadratic growth would pass the limit.
            if len(times) > 1:
                growth = math.log(times[-1][1] / times[-2][1], 4)
                if times[-1][1] * 4 ** max(growth, 1) > limit:
                    break
        growth = math.log(times[-1][1] / times[-2][1], 4)
        print(f"{name:12} growth {growth:4.1f}  " + "  ".join(f"{s // 1024}K {t:.4f}" for s, t in times), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seed", type=int, default=SEED)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("corpus").add_argument("--out", required=True)
    one = commands.add_parser("run")
    one.add_argument("--out", required=True)
    one.add_argument("--misses", type=int, default=0)
    two = commands.add_parser("compare")
    two.add_argument("old")
    two.add_argument("new")
    fast = commands.add_parser("speed")
    fast.add_argument("--pipeline", action="store_true")
    fast.add_argument("--max-seconds", type=float, default=4.0)
    fast.add_argument("--only", nargs="*", default=[])
    args = parser.parse_args()

    if args.command == "speed":
        speed(args.pipeline, args.max_seconds, args.only)
        return
    cases = build(args.seed)
    if args.command == "corpus":
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.writelines(json.dumps(asdict(c)) + "\n" for c in cases)
        print(f"{len(cases)} cases, {sum(c.positive for c in cases)} positive, sha256 {corpus_digest(cases)}")
    elif args.command == "run":
        result = measure(cases)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(result, handle)
        table(cases, result, args.misses)
    else:
        loaded = [json.load(open(path, encoding="utf-8")) for path in (args.old, args.new)]
        if any(x["corpus"] != corpus_digest(cases) for x in loaded):
            raise SystemExit("the results come from another corpus; run both again")
        compare(cases, *loaded)


if __name__ == "__main__":
    main()
