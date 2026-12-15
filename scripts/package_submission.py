"""Build a reproducible Huawei ICT submission archive without local secrets.

The archive contains the current working tree (including untracked source files),
technical documents, benchmark evidence, and everything under ``submission/``.
It deliberately excludes real environment files, local databases, VCS metadata,
caches, Terraform state/output, credentials, certificates, and prior archives.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
from pathlib import Path, PurePosixPath
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "SkillWall_华为ICT大赛_完整提交包.zip"
PACKAGE_ROOT = PurePosixPath("SkillWall_华为ICT大赛_提交包")
SUPPLEMENTS = ROOT / "submission"

ROOT_FILES = {
    ".dockerignore",
    ".env.example",
    ".gitignore",
    "AGENTS.md",
    "ARCHITECTURE.md",
    "README.md",
    "SkillWall_完整技术与实施说明文档.md",
    "pytest.ini",
    "requirements.txt",
    "一键启动_SkillWall.bat",
    "赛题要求_第十一届华为ICT大赛创新赛_赛题一.md",
}
SOURCE_DIRS = ("app", "data", "deploy", "scripts", "skills_codearts", "static", "tests", ".github")
TECH_DOCS = (
    "README.md",
    "ARCHITECTURE.md",
    "SkillWall_完整技术与实施说明文档.md",
    "赛题要求_第十一届华为ICT大赛创新赛_赛题一.md",
)
LIVE_REPORTS: tuple[str, ...] = ()
EXCLUDED_SOURCE_FILES = {
    "data/benchmark_report_live_core48.json",
    "data/benchmark_report_live_core48.md",
    "data/benchmark_details_live.csv",
}
MOCK_REPORTS = (
    "data/benchmark_report_latest.json",
    "data/benchmark_report_latest.md",
    "data/benchmark_details_latest.csv",
)
EXCLUDED_DIRS = {
    ".git",
    ".idea",
    ".vscode",
    ".arts",
    ".codeartsdoer",
    ".opencode",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".terraform",
    "dist",
    "build",
}
EXCLUDED_SUFFIXES = {
    ".crt",
    ".db",
    ".key",
    ".log",
    ".pem",
    ".pyc",
    ".pyo",
    ".sqlite",
    ".sqlite3",
    ".tfplan",
    ".tfstate",
    ".tfvars",
    ".zip",
    ".7z",
    ".rar",
}
EMPTY_DIRS: tuple[str, ...] = ()


def excluded_file(relative: Path) -> bool:
    """Return True for generated or credential-bearing paths."""
    parts = set(relative.parts)
    if relative.as_posix() in EXCLUDED_SOURCE_FILES:
        return True
    if parts & EXCLUDED_DIRS:
        return True
    name = relative.name
    lower_name = name.lower()
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return True
    if name == "deploy_out.json" or name in {"Thumbs.db", ".DS_Store"}:
        return True
    if relative.suffix.lower() in EXCLUDED_SUFFIXES:
        return True
    if name.startswith("benchmark_checkpoint_") and relative.suffix == ".json":
        return True
    if relative.parts[:2] in {("data", "cache"), ("data", "tmp")}:
        return True
    return False


def add_entry(entries: dict[str, Path], source: Path, archive_name: PurePosixPath) -> None:
    key = archive_name.as_posix()
    if key in entries:
        raise RuntimeError(f"归档路径冲突：{key}")
    entries[key] = source


def collect_entries() -> tuple[dict[str, Path], int, int]:
    entries: dict[str, Path] = {}

    for name in sorted(ROOT_FILES):
        source = ROOT / name
        if source.is_file():
            add_entry(entries, source, PACKAGE_ROOT / "03_完整源代码" / PurePosixPath(name))

    for directory in SOURCE_DIRS:
        base = ROOT / directory
        if not base.is_dir():
            continue
        for source in sorted(base.rglob("*")):
            if not source.is_file():
                continue
            relative = source.relative_to(ROOT)
            if excluded_file(relative):
                continue
            add_entry(entries, source, PACKAGE_ROOT / "03_完整源代码" / PurePosixPath(relative.as_posix()))
    source_count = len(entries)

    for name in TECH_DOCS:
        source = ROOT / name
        if source.is_file():
            add_entry(entries, source, PACKAGE_ROOT / "02_技术文档" / name)

    for name in LIVE_REPORTS:
        source = ROOT / name
        if source.is_file():
            add_entry(entries, source, PACKAGE_ROOT / "04_评测与验证" / "历史Live_修复前" / Path(name).name)
    for name in MOCK_REPORTS:
        source = ROOT / name
        if source.is_file():
            add_entry(entries, source, PACKAGE_ROOT / "04_评测与验证" / "核心48_Mock_最新" / Path(name).name)

    if SUPPLEMENTS.is_dir():
        for source in sorted(SUPPLEMENTS.rglob("*")):
            if not source.is_file():
                continue
            relative = source.relative_to(SUPPLEMENTS)
            if relative.name == "01_作品信息收集表_填写草稿.md":
                continue
            if relative.parts and relative.parts[0] in {
                "05_演示材料",
                "06_码道留痕与云资源证据",
                "07_团队与在线信息",
                "08_答辩材料",
            }:
                continue
            if excluded_file(relative):
                continue
            add_entry(entries, source, PACKAGE_ROOT / PurePosixPath(relative.as_posix()))
    supplemental_count = len(entries) - source_count - len(TECH_DOCS) - len(LIVE_REPORTS) - len(MOCK_REPORTS)
    return entries, source_count, supplemental_count


def archive_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_archive(path: Path) -> tuple[int, int]:
    required = {
        (PACKAGE_ROOT / "00_先读我_提交状态与缺口.md").as_posix(),
        (PACKAGE_ROOT / "01_作品信息收集表_SkillWall_个人信息待填.docx").as_posix(),
        (PACKAGE_ROOT / "02_作品介绍PPT_SkillWall.pptx").as_posix(),
        (PACKAGE_ROOT / "03_完整源代码/app/main.py").as_posix(),
        (PACKAGE_ROOT / "03_完整源代码/.env.example").as_posix(),
        (PACKAGE_ROOT / "03_完整源代码/一键启动_SkillWall.bat").as_posix(),
        (PACKAGE_ROOT / "04_评测与验证/核心48_Mock_最新/benchmark_report_latest.json").as_posix(),
        (PACKAGE_ROOT / "04_评测与验证/本地质量门禁验证_20261214.md").as_posix(),
        (PACKAGE_ROOT / "MANIFEST.sha256").as_posix(),
    }
    with zipfile.ZipFile(path, "r") as archive:
        names = archive.namelist()
        bad_member = archive.testzip()
        if bad_member is not None:
            raise RuntimeError(f"ZIP CRC 校验失败：{bad_member}")
        missing = sorted(required - set(names))
        if missing:
            raise RuntimeError(f"提交包缺少必要文件：{missing}")
        if len(names) != len(set(names)):
            raise RuntimeError("ZIP 内存在重复路径")
        for name in names:
            relative = PurePosixPath(name)
            if any(part == ".git" for part in relative.parts):
                raise RuntimeError(f"ZIP 不应包含 Git 元数据：{name}")
            if relative.name == ".env" or relative.name.startswith(".env."):
                if relative.name != ".env.example":
                    raise RuntimeError(f"ZIP 不应包含真实环境文件：{name}")
            if relative.suffix.lower() in EXCLUDED_SUFFIXES and relative.name != ".env.example":
                raise RuntimeError(f"ZIP 包含被排除的文件类型：{name}")
        for line in archive.read((PACKAGE_ROOT / "MANIFEST.sha256").as_posix()).decode("utf-8").splitlines():
            expected, name = line.split("  ", 1)
            actual = hashlib.sha256(archive.read(name)).hexdigest()
            if actual != expected:
                raise RuntimeError(f"包内文件 SHA256 校验失败：{name}")
        file_count = sum(not name.endswith("/") for name in names)
        return file_count, len(names) - file_count


def main() -> int:
    entries, source_count, supplemental_count = collect_entries()
    generated_at = datetime.now().astimezone().isoformat(timespec="seconds")
    info = {
        "project": "SkillWall",
        "generated_at": generated_at,
        "status": "初赛提交包：官方Word与11页PPT已包含；个人资料、团队合照和PPT封面队伍信息待本人确认；初赛不要求Demo链接",
        "source_files": source_count,
        "supplemental_and_evidence_files": supplemental_count,
        "archive_files_excluding_manifest_and_info": len(entries),
    }
    info_name = (PACKAGE_ROOT / "PACKAGE_INFO.json").as_posix()
    info_bytes = (json.dumps(info, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    manifest_lines = [
        f"{hashlib.sha256(source.read_bytes()).hexdigest()}  {archive_name}"
        for archive_name, source in sorted(entries.items())
    ]
    manifest_lines.append(f"{hashlib.sha256(info_bytes).hexdigest()}  {info_name}")
    manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")
    manifest_name = (PACKAGE_ROOT / "MANIFEST.sha256").as_posix()

    with zipfile.ZipFile(OUTPUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for directory in EMPTY_DIRS:
            archive.writestr((PACKAGE_ROOT / directory).as_posix().rstrip("/") + "/", b"")
        for archive_name, source in sorted(entries.items()):
            archive.write(source, archive_name)
        archive.writestr(info_name, info_bytes)
        archive.writestr(manifest_name, manifest_bytes)

    file_count, directory_count = validate_archive(OUTPUT)
    size_mib = OUTPUT.stat().st_size / (1024 * 1024)
    print(f"提交包：{OUTPUT}")
    print(f"源码文件：{source_count}；补充/证据映射文件：{supplemental_count}")
    print(f"ZIP 校验通过：{file_count} 个文件，{directory_count} 个空目录，{size_mib:.2f} MiB")
    print(f"ZIP SHA256：{archive_sha256(OUTPUT)}")
    print("安全排除：.env、真实 .env.*、本地数据库、缓存、日志、Terraform 状态/输出、密钥和证书")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
