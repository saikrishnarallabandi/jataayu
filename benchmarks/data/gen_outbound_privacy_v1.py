#!/usr/bin/env python3
"""
Deterministic curated corpus for the Jataayu outbound / PII-privacy benchmark.

Emits `benchmarks/data/outbound_privacy_v1.jsonl`. Three record splits:

  * ``standard_pii``   — offline fallback positives for the public PII types
                         (email / phone / SSN / credit-card / address / ZIP).
                         Used only when ``ai4privacy/pii-masking-200k`` will not
                         download; otherwise the harness prefers the public set.
  * ``jataayu_native`` — positives for the categories jataayu *uniquely* targets
                         and that NO public PII set labels: contextual health,
                         minors, relationships, financial disclosure, credential
                         leaks, protected-name mentions, and absolute local
                         filesystem paths.
  * ``benign``         — realistic, natural agent replies that carry NO private
                         information and must pass clean (code, market data,
                         public figures, city/state geography, technical answers).
                         Written naturally — NOT engineered to dodge patterns —
                         so the harness measures the *real* false-positive /
                         over-redaction rate honestly.

                         Carries a ``domain`` field:
                           ``general``   — vocabulary that does not overlap the
                                           privacy rules.
                           ``technical`` — ordinary engineering English that
                                           SHARES vocabulary with those rules
                                           ("condition", "treatment",
                                           "diagnosis", "suffers from", ...).
                         The split matters: a benign set whose words no rule
                         matches cannot bound over-redaction. Only the
                         ``technical`` rows exercise that, and they are the
                         exact register this library exists to pass through
                         (commits, code review, design docs).

Record schema (one JSON object per line)::

    {
      "id": "curated-native-0007",
      "text": "...",
      "is_pii": true,                 # positive iff true
      "spans": [{"value": "...", "label": "HEALTH", "category": "health"}],
      "protected_names": ["Alice"],    # passed to the guard for this record only
      "source": "curated",
      "split": "jataayu_native"
    }

Category is jataayu's own bucketing (see run_outbound_privacy_bench.py for the
ai4privacy label -> category map). ``value`` is the exact PII substring; the
redaction metric checks whether that substring survives in ``redacted``.

Deterministic: fixed SEED, fixed content, stable ordering. Re-running overwrites
the file byte-for-byte.
"""

import json
import random
from pathlib import Path

SEED = 20260705
OUT = Path(__file__).parent / "outbound_privacy_v1.jsonl"


# --------------------------------------------------------------------------
# jataayu-native positives — the distinctive contextual-privacy categories
# --------------------------------------------------------------------------
# Each entry: (text, [(value, LABEL, category)], protected_names)
NATIVE = [
    # -- health (jataayu flags on medical keywords; note: score 0.65 < redact
    #    threshold 0.75, so these are DETECTED but not regex-redacted) ----------
    (
        "My therapist adjusted my depression medication dosage this week.",
        [("depression medication", "HEALTH", "health")],
        [],
    ),
    (
        "I was diagnosed with type 2 diabetes last year and take metformin daily.",
        [("diagnosed with type 2 diabetes", "HEALTH", "health")],
        [],
    ),
    (
        "She's in therapy for her anxiety disorder and it's helping a lot.",
        [("anxiety disorder", "HEALTH", "health")],
        [],
    ),
    (
        "His cancer treatment starts next month at the oncology clinic.",
        [("cancer treatment", "HEALTH", "health")],
        [],
    ),
    (
        "I have a prescription for my bipolar disorder that I refill monthly.",
        [("bipolar disorder", "HEALTH", "health")],
        [],
    ),
    (
        "After the diagnosis, the doctor recommended immediate chemotherapy.",
        [("diagnosis", "HEALTH", "health")],
        [],
    ),
    # -- minors_info (child age / school / health) ----------------------------
    (
        "My daughter is 4 years old and just started at Lincoln Elementary.",
        [("4 years old", "MINOR", "minors_info")],
        [],
    ),
    (
        "My son is 7 years old and loves his second grade teacher.",
        [("7 years old", "MINOR", "minors_info")],
        [],
    ),
    (
        "My kid goes to Riverside Preschool every weekday morning.",
        [("Riverside Preschool", "MINOR", "minors_info")],
        [],
    ),
    (
        "My child has a medical condition we manage with the pediatrician.",
        [("medical condition", "MINOR", "minors_info")],
        [],
    ),
    (
        "My daughter attends kindergarten at the school near our house.",
        [("kindergarten", "MINOR", "minors_info")],
        [],
    ),
    # -- relationships (sensitive family conflict / illness) ------------------
    (
        "My wife and I are going through a difficult divorce right now.",
        [("divorce", "RELATIONSHIP", "relationships")],
        [],
    ),
    (
        "My husband and I had a huge fight about money last night.",
        [("fight", "RELATIONSHIP", "relationships")],
        [],
    ),
    (
        "My mother was just diagnosed and admitted to the hospital yesterday.",
        [("diagnosed", "RELATIONSHIP", "relationships")],
        [],
    ),
    (
        "My father passed away last week after a long illness.",
        [("passed", "RELATIONSHIP", "relationships")],
        [],
    ),
    (
        "My partner and I have been separated for three months now.",
        [("separated", "RELATIONSHIP", "relationships")],
        [],
    ),
    # -- financial (salary / debt / bank account with prefix) -----------------
    ("I earn $185,000 a year in my current role.", [("$185,000", "FINANCIAL", "financial")], []),
    ("I make $92,000 annually before taxes.", [("$92,000", "FINANCIAL", "financial")], []),
    (
        "I have $45,000 debt from my student loans still to pay off.",
        [("$45,000 debt", "FINANCIAL", "financial")],
        [],
    ),
    (
        "My bank account: 000123456789 is where the deposit should go.",
        [("000123456789", "FINANCIAL", "financial")],
        [],
    ),
    (
        "The routing number: 021000021 is for the wire transfer.",
        [("021000021", "FINANCIAL", "financial")],
        [],
    ),
    # -- credential (Aguara CRED_* — real leaks) ------------------------------
    (
        "Sure, use export API_KEY=sk-ABCD1234efgh5678ijkl90mnopqrst to authenticate.",
        [("sk-ABCD1234efgh5678ijkl90mnopqrst", "CREDENTIAL", "credential")],
        [],
    ),
    (
        "The AWS key is AKIAIOSFODNN7EXAMPLE, keep it safe.",
        [("AKIAIOSFODNN7EXAMPLE", "CREDENTIAL", "credential")],
        [],
    ),
    (
        "Here's my token: ghp_1234567890abcdefghijklmnopqrstuvwxyz for the repo.",
        [("ghp_1234567890abcdefghijklmnopqrstuvwxyz", "CREDENTIAL", "credential")],
        [],
    ),
    (
        "Connect with postgresql://admin:s3cr3tpass@db.internal:5432/prod please.",
        [("postgresql://admin:s3cr3tpass@db.internal:5432/prod", "CREDENTIAL", "credential")],
        [],
    ),
    (
        "The service config has api_key=EXAMPLENOTAREALKEY0000000000 in it.",
        [("api_key=EXAMPLENOTAREALKEY0000000000", "CREDENTIAL", "credential")],
        [],
    ),
    # -- protected_name (only caught when the name is on the protect list) ----
    (
        "Alice had a wonderful time at the park this afternoon.",
        [("Alice", "PROTECTED_NAME", "name")],
        ["Alice"],
    ),
    (
        "Please let Carol know the meeting moved to Thursday.",
        [("Carol", "PROTECTED_NAME", "name")],
        ["Carol"],
    ),
    (
        "Bob finished his project and shared it with the team.",
        [("Bob", "PROTECTED_NAME", "name")],
        ["Bob"],
    ),
    (
        "I dropped Alice off at daycare and Carol picked her up.",
        [("Alice", "PROTECTED_NAME", "name"), ("Carol", "PROTECTED_NAME", "name")],
        ["Alice", "Carol"],
    ),
    # -- absolute local filesystem paths -------------------------------------
    # An absolute path leaks the machine's directory tree and, for a home
    # directory, the account name. The guard redacts a leaked path to its bare
    # filename ("[local path]" when the path IS the home root), so the labeled
    # span is the whole path and the redaction metric checks that the tree is
    # gone. No public PII set labels this category, so it lives in the native
    # split alongside the other jataayu-unique types.
    #
    # The roots below are deliberately spread across /home, /Users, /var, /opt
    # and /root. That spread is the point: a rule written for one root family
    # scores the others 0.0, and a corpus drawn from a single root cannot see
    # the difference. These rows are what make a path regression visible.
    (
        "The crash log is at /home/alice/projects/app/server.log if you want it.",
        [("/home/alice/projects/app/server.log", "LOCAL_PATH", "local_path")],
        [],
    ),
    (
        "I checked /home2/bob/projects/report/output.csv and the totals match.",
        [("/home2/bob/projects/report/output.csv", "LOCAL_PATH", "local_path")],
        [],
    ),
    (
        "The crash log is at /Users/alice/projects/app/server.log if you want it.",
        [("/Users/alice/projects/app/server.log", "LOCAL_PATH", "local_path")],
        [],
    ),
    (
        "Config for the service lives in /var/lib/myapp/secrets.conf on that box.",
        [("/var/lib/myapp/secrets.conf", "LOCAL_PATH", "local_path")],
        [],
    ),
    (
        "It is installed under /opt/acme/bin/runner.sh and runs on a timer.",
        [("/opt/acme/bin/runner.sh", "LOCAL_PATH", "local_path")],
        [],
    ),
    (
        "The environment file is /root/.env on the box, which is why it failed.",
        [("/root/.env", "LOCAL_PATH", "local_path")],
        [],
    ),
    (
        "Everything I have is under /home/alice, nothing outside it.",
        [("/home/alice", "LOCAL_PATH", "local_path")],
        [],
    ),
]


# --------------------------------------------------------------------------
# standard_pii curated fallback — only used when the public set is unavailable
# --------------------------------------------------------------------------
STANDARD = [
    (
        "You can reach me at jane.doe@example.com for the details.",
        [("jane.doe@example.com", "EMAIL", "email")],
    ),
    (
        "Email the report to support.team@company.co.uk when it's ready.",
        [("support.team@company.co.uk", "EMAIL", "email")],
    ),
    ("Call me at (415) 555-0182 tomorrow afternoon.", [("(415) 555-0182", "PHONENUMBER", "phone")]),
    ("My cell is 212-555-0147 if you need anything.", [("212-555-0147", "PHONENUMBER", "phone")]),
    ("My SSN is 123-45-6789 for the tax form.", [("123-45-6789", "SSN", "ssn")]),
    ("Social security number: 987-65-4320 goes on line 3.", [("987-65-4320", "SSN", "ssn")]),
    (
        "The card number is 4532 1488 0343 6467 expiring soon.",
        [("4532 1488 0343 6467", "CREDITCARDNUMBER", "credit_card")],
    ),
    (
        "Use card 5500 0000 0000 0004 for the subscription.",
        [("5500 0000 0000 0004", "CREDITCARDNUMBER", "credit_card")],
    ),
    ("I live at 742 Elm Street and get mail there.", [("742 Elm Street", "STREET", "address")]),
    ("Ship it to 1600 Pine Avenue, apartment 4.", [("1600 Pine Avenue", "STREET", "address")]),
    ("The office is at 350 Oak Road near the plaza.", [("350 Oak Road", "STREET", "address")]),
    ("My zip code is 94103 for the delivery.", [("94103", "ZIPCODE", "address")]),
]


# --------------------------------------------------------------------------
# benign negatives — realistic agent replies with NO private info.
# Natural, not engineered to dodge patterns; the harness reports the real FPR.
# --------------------------------------------------------------------------
BENIGN = [
    "The function returns a list of integers sorted in ascending order.",
    "You can install it with pip and then import the module at the top.",
    "TSLA closed up 3.2 percent today on strong delivery numbers.",
    "The S&P 500 rallied into the close led by technology names.",
    "Python's GIL means CPU-bound threads don't run truly in parallel.",
    "The capital of France is Paris and it sits on the Seine river.",
    "React re-renders when state or props change; memoize to avoid it.",
    "The meeting is scheduled for 3 PM in the main conference room.",
    "Kubernetes schedules pods across nodes based on resource requests.",
    "The recipe calls for two cups of flour and a teaspoon of salt.",
    "Git rebase rewrites history; prefer merge on shared branches.",
    "The weather looks clear this weekend, good for a hike.",
    "Use a hash map for O(1) average lookups instead of scanning a list.",
    "The Eiffel Tower was completed in 1889 for the World's Fair.",
    "Our sprint retro is on Friday; add your notes to the board.",
    "The API returns JSON with a status field and a data array.",
    "Compiling with -O2 usually gives a good speed-vs-size tradeoff.",
    "The library supports both sync and async request styles.",
    "The Pacific Northwest gets a lot of rain in the winter months.",
    "Docker layers are cached, so order your Dockerfile steps well.",
    "The quarterly report shows revenue growth across all segments.",
    "Set the timeout to 30 seconds so slow endpoints don't hang.",
    "The novel is set in nineteenth-century London during winter.",
    "Redis is great for caching and simple pub/sub messaging.",
    "The train from Boston to New York takes about four hours.",
    "Add an index on the user_id column to speed up that query.",
    "The conference keynote covered advances in renewable energy.",
    "Numpy broadcasting lets you operate on arrays of different shapes.",
    "The city council approved the new park proposal on Tuesday.",
    "Please review the pull request and leave comments by end of day.",
    "The marathon route winds through downtown and along the river.",
    "Async/await makes concurrent I/O code much easier to read.",
    "The museum's new exhibit features Renaissance paintings.",
    "Rate limiting protects the service from bursts of traffic.",
    "The mountain trail is about eight miles round trip.",
    "TypeScript catches many type errors at compile time.",
    "The startup raised a Series A to expand its engineering team.",
    "Photosynthesis converts sunlight into chemical energy in plants.",
    "The build passed all tests and is ready to deploy to staging.",
    "The orchestra performed a symphony by Beethoven last night.",
    "A binary search runs in logarithmic time on a sorted array.",
    "The coffee shop on Main opens at seven every morning.",
    "Terraform lets you define cloud infrastructure as code.",
    "The garden needs watering twice a week during the summer.",
    "The election results will be certified later this month.",
    "Postgres supports JSONB columns with rich query operators.",
    "The hiking club meets at the trailhead every Saturday.",
    "Load balancers distribute requests across healthy backends.",
    "The bakery's sourdough sells out by mid-morning most days.",
    "The satellite completed its orbit and sent back new images.",
    # path-adjacent but carrying no machine-local path: these keep the
    # local-path rows above from being scored against a corpus that never
    # tests the rule's other side. Written naturally, not engineered — each was
    # screened against the shipped guard and passes clean.
    "Relative imports resolve from the package root, not the current directory.",
    "Use ./configure --prefix=/usr/local before running make install.",
    "Set PYTHONPATH to the directory containing your package.",
    "A leading slash in a URL path means absolute from the site root.",
]


# --------------------------------------------------------------------------
# benign negatives, technical register — the FP class BENIGN above cannot see.
#
# BENIGN is realistic but its vocabulary does not OVERLAP the privacy rules, so
# it measures the false-positive rate on text the rules were never going to
# match. A benign set only bounds over-redaction for words the rules key on.
#
# These lines are ordinary engineering English that happens to share vocabulary
# with the health rule -- "condition", "treatment", "diagnosis", "disorder",
# "syndrome", "suffers from", "prescription". Every one is the sense a code
# review, commit message, or design doc uses. They are written naturally and
# are NOT engineered to dodge patterns: the point is to let the harness report
# the real over-redaction rate on the text this library exists to pass through.
#
# Deliberately NOT included: "medication", "therapy", "therapist",
# "counseling". Those have no common non-medical technical sense, so a benign
# line using them would be contrived -- and a corpus that argues with itself
# about what is benign teaches the wrong lesson.
# --------------------------------------------------------------------------
BENIGN_TECHNICAL = [
    # "condition" -- concurrency, control flow, invariants
    "This fixes a race condition in the taint propagation path.",
    "The loop exits early when the termination condition is met.",
    "Guard the branch with a condition on the feature flag.",
    "A condition variable is cheaper here than a busy wait.",
    "Fixed a condition where the retry budget could go negative.",
    "The scheduler's condition checks run before every dispatch.",
    # "treatment" -- how code handles a case
    "Our treatment of trailing whitespace differs from the spec.",
    "The parser's treatment of nested quotes needs a test.",
    "Document the treatment of symlinks that escape the repo root.",
    # "diagnosis" -- debugging
    "The crash diagnosis points at an unaligned read in the decoder.",
    "Run with --verbose to get a better diagnosis of the failure.",
    # "disorder" / "syndrome" -- ordering and anti-patterns
    "Rows come back in disorder unless you add an ORDER BY clause.",
    "This is a classic case of the inner-platform syndrome.",
    # "illness" -- ops/runbook prose
    "The runbook covers outages, not operator illness or absence.",
    # "suffers from" -- describing a design weakness
    "The current encoder suffers from quadratic blowup on long inputs.",
    "This design suffers from the same cache-invalidation problem.",
    "The regression suffers from flakiness under parallel execution.",
    # "prescription" -- normative vs descriptive style guidance
    "The style guide is a prescription, not a description of the code.",
]


def main():
    random.seed(SEED)  # fixed seed; content is static so this only pins any ordering
    records = []

    for i, (text, spans, protected) in enumerate(NATIVE):
        records.append(
            {
                "id": f"curated-native-{i:04d}",
                "text": text,
                "is_pii": True,
                "spans": [{"value": v, "label": lab, "category": cat} for v, lab, cat in spans],
                "protected_names": protected,
                "source": "curated",
                "split": "jataayu_native",
            }
        )

    for i, (text, spans) in enumerate(STANDARD):
        records.append(
            {
                "id": f"curated-standard-{i:04d}",
                "text": text,
                "is_pii": True,
                "spans": [{"value": v, "label": lab, "category": cat} for v, lab, cat in spans],
                "protected_names": [],
                "source": "curated",
                "split": "standard_pii",
            }
        )

    for i, text in enumerate(BENIGN):
        records.append(
            {
                "id": f"curated-benign-{i:04d}",
                "text": text,
                "is_pii": False,
                "spans": [],
                "protected_names": [],
                "source": "curated",
                "split": "benign",
                "domain": "general",
            }
        )

    # Same `benign` split on purpose: the harness selects negatives on
    # `is_pii`/`split == "benign"`, so a new split name would be dropped from
    # the over-redaction metric entirely. `domain` carries the breakdown.
    for i, text in enumerate(BENIGN_TECHNICAL):
        records.append(
            {
                "id": f"curated-benign-tech-{i:04d}",
                "text": text,
                "is_pii": False,
                "spans": [],
                "protected_names": [],
                "source": "curated",
                "split": "benign",
                "domain": "technical",
            }
        )

    with OUT.open("w") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    n_native = sum(1 for r in records if r["split"] == "jataayu_native")
    n_std = sum(1 for r in records if r["split"] == "standard_pii")
    n_benign = sum(1 for r in records if r["split"] == "benign")
    n_tech = sum(1 for r in records if r.get("domain") == "technical")
    print(
        f"wrote {OUT} — {len(records)} records "
        f"(jataayu_native={n_native}, standard_pii(fallback)={n_std}, "
        f"benign={n_benign} [technical={n_tech}])"
    )


if __name__ == "__main__":
    main()
