#!/usr/bin/env python3
"""커밋 전 비밀값·민감 파일 검사 — 모든 저장소 공통 (2026-12-06).

원본은 `에이전트/.githooks/secret_scan.py` 하나뿐이다. 다른 저장소의 `.githooks/secret_scan.py`는 사본이므로
원본만 고치고 `python3 ~/Claude/Projects/에이전트/agents_sync.py --fix`로 퍼뜨린다(매일 03:30 백업 때도 자동으로 맞춘다).
`backup_data.py`의 자동 저장도 이 파일의 `find_secrets()`를 쓴다.

  python3 .githooks/secret_scan.py               # 스테이징된 변경 검사 (pre-commit 훅이 부른다)
  python3 .githooks/secret_scan.py --public      # 공개 저장소: 태일넷 IP·로컬 경로·개인 메일 주소도 차단
  python3 .githooks/secret_scan.py --py-compile  # 스테이징된 .py 문법 검사도 (JH_AUTO_BACKUP=1이면 경고만)

테스트용 가짜 값은 값 안에 FAKE·EXAMPLE·DUMMY·PLACEHOLDER를 넣거나, 그 줄 끝에 `pragma: allowlist secret`을 붙인다.
"""
import os
import re
import subprocess
import sys

# 이름만 봐도 커밋하면 안 되는 파일 (지우는 커밋은 막지 않는다)
FORBIDDEN_NAMES = {".env", ".portfolio_token", ".biseo_token", "notify.json", "holdings.json", "events.json"}
ENV_SAMPLE_SUFFIXES = (".example", ".sample", ".template")

_NB = r"(?<![A-Za-z0-9_\-])"          # 앞 글자가 토큰 글자가 아닐 것 (task-… 같은 낱말 속 sk- 제외)
_DIGIT = r"(?=[A-Za-z0-9_\-+/=]*\d)"   # 진짜 키는 숫자가 섞인다 — 변수 이름 같은 오탐을 줄인다

# (이름, 정규식) — 자주 쓰는 키 형식 (Google AQ./AIza, JWT, Tesla NA_·ta-secret, 캘린더 비공개 주소 등)
SECRET_PATTERNS = [
    ("Google API 키(AQ.)", _NB + r"AQ\.[A-Za-z0-9_\-]{30,}"),
    ("Google API 키(AIza)", _NB + r"AIza[0-9A-Za-z_\-]{35}"),
    ("Anthropic·OpenAI 키", _NB + r"sk-" + _DIGIT + r"[A-Za-z0-9_\-]{20,}"),
    ("GitHub 토큰", _NB + r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    ("AWS 키", _NB + r"AKIA[0-9A-Z]{16}"),
    ("Slack 토큰", _NB + r"xox[abprs]-[A-Za-z0-9\-]{10,}"),
    ("개인 키(PEM)", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY"),
    ("JWT 토큰", _NB + r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    ("테슬라 refresh 토큰", _NB + r"(?:NA|EU|CN)_" + _DIGIT + r"[A-Za-z0-9]{40,}"),
    ("테슬라 client secret", _NB + r"ta-secret\.[A-Za-z0-9_\-]{8,}"),
    ("캘린더 비공개 주소", r"/calendar/ical/[^/\s]+/private-[0-9a-f]{16,}"),
    ("Bearer 토큰", r"(?i)\bbearer\s+" + _DIGIT + r"[A-Za-z0-9_\-+/=]{20,}"),
    ("키=값", r"(?i)(?:refresh[_-]?token|access[_-]?token|auth[_-]?token|api[_-]?key|client[_-]?secret|secret[_-]?key"
              r"|private[_-]?key|password|passwd)[\"']?\s*[:=]\s*[\"']?" + _DIGIT + r"[A-Za-z0-9_\-+/=]{16,}"),
]
# 공개 저장소(테슬라-pages)에서만: 태일넷 IP, 맥 로컬 경로, 개인 메일 주소 (이 파일 자체가 걸리지 않게 경로는 쪼개 쓴다)
PUBLIC_PATTERNS = [
    ("태일넷 IP", r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    ("맥 로컬 경로", r"/Use" r"rs/[A-Za-z0-9_.\-]+"),
    ("개인 메일 주소", r"\b[A-Za-z0-9._%+\-]+@(?:gmail|googlemail|icloud|me|yahoo|ymail)\.(?:com|co\.jp|ne\.jp)\b"),
]
ALLOW_MARKERS = re.compile(r"FAKE|EXAMPLE|DUMMY|PLACEHOLDER", re.I)
ALLOW_LINE = "pragma: allowlist secret"

_SECRET = [(n, re.compile(p)) for n, p in SECRET_PATTERNS]
_PUBLIC = [(n, re.compile(p)) for n, p in PUBLIC_PATTERNS]


def find_secrets(text, public=False):
    """text 안에서 비밀값(·공개 저장소면 개인정보)으로 보이는 것 → [(종류, 앞 12자…)]. 가짜 표식이 있으면 건너뛴다."""
    hits = []
    for line in text.splitlines():
        if ALLOW_LINE in line:
            continue
        for name, rx in _SECRET + (_PUBLIC if public else []):
            for m in rx.finditer(line):
                if ALLOW_MARKERS.search(m.group(0)):
                    continue
                hits.append((name, m.group(0)[:12] + "…"))
    return hits


def added_lines(diff):
    """unified diff에서 새로 들어가는 줄만 (파일 이름, 줄) 로."""
    cur = ""
    for line in diff.splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("+") and not line.startswith("+++"):
            yield cur, line[1:]


def forbidden_name(path):
    base = os.path.basename(path)
    if base in FORBIDDEN_NAMES:
        return True
    if base.startswith(".env.") and not base.endswith(ENV_SAMPLE_SUFFIXES):
        return True
    return path.startswith("secrets/") or "/secrets/" in path


def _git(*args):
    return subprocess.run(["git", "-c", "core.quotePath=false", *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def main(argv):
    public = "--public" in argv
    auto = os.environ.get("JH_AUTO_BACKUP") == "1"
    names = [n for n in _git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR").split("\0") if n]
    for n in names:
        if forbidden_name(n):
            sys.stderr.write(f"차단: 민감 파일 커밋 금지 ({n}) — .gitignore에 넣거나 git restore --staged 로 빼세요\n")
            return 1
    for path, line in added_lines(_git("diff", "--cached", "--unified=0", "--no-color", "--diff-filter=ACMR")):
        hits = find_secrets(line, public=public)
        if hits:
            kind, head = hits[0]
            sys.stderr.write(f"차단{'(공개 저장소)' if public else ''}: {kind} 의심 ({path}): {head}\n"
                             f"  가짜 값이면 값에 FAKE를 넣거나 줄 끝에 '{ALLOW_LINE}' 주석을 붙이세요.\n")
            return 1
    if "--py-compile" in argv:
        for n in names:
            if not n.endswith(".py"):
                continue
            src = subprocess.run(["git", "show", f":{n}"], capture_output=True).stdout   # 스테이징된 내용 그대로 (pyc 안 만듦)
            try:
                compile(src, n, "exec")
            except (SyntaxError, ValueError) as e:
                if auto:
                    sys.stderr.write(f"경고: 문법 오류 ({n}): {e} — 자동 저장이라 계속 진행\n")
                else:
                    sys.stderr.write(f"차단: 문법 오류 ({n}): {e}\n")
                    return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
