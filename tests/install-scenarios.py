#!/usr/bin/env python3
"""Сценарные тесты install.sh: свежий Codex, богатый Claude, dry-run, invalid JSON, symlink."""
import json
import os
import shutil
import stat
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_PARENT = os.environ.get("AGENT_GUARD_TEST_TMP") or tempfile.gettempdir()
BASE = tempfile.mkdtemp(prefix="agent-guard-scen-", dir=BASE_PARENT)
# Все прогоны install.sh идут из пустого временного каталога: иначе при запуске теста
# из корня проекта `--harness auto` видит живой `.opencode/` и пишет туда плагин
# (инцидент 19.12.2026: тест оставил .opencode/plugins/agent-guard.ts с путём в удалённый scratch).
WORKDIR = os.path.join(BASE, "cwd")
os.makedirs(WORKDIR, exist_ok=True)
BASE_ENV = os.environ.copy()
fail = 0


def check(name, cond, info=""):
    global fail
    if cond:
        print("ok  ", name)
    else:
        fail += 1
        print("FAIL", name, info[:400])


def run(args, env=None):
    e = env or BASE_ENV
    r = subprocess.run(["bash", ROOT + "/install.sh", *args], text=True, capture_output=True,
                       env=e, cwd=WORKDIR)
    return r.returncode, r.stdout + r.stderr


def run_uninstall(args, env=None):
    e = env or BASE_ENV
    r = subprocess.run(["bash", ROOT + "/uninstall.sh", *args], text=True, capture_output=True,
                       env=e, cwd=WORKDIR)
    return r.returncode, r.stdout + r.stderr


def common(t):
    return ["--no-root", "--home", f"{t}/opt", "--etc", f"{t}/etc", "--bin", f"{t}/bin"]


def fake_codex(t):
    d = os.path.join(t, "fakebin")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "codex")
    with open(p, "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(p, 0o755)
    e = dict(BASE_ENV)
    e["PATH"] = d + ":" + e["PATH"]
    return e


try:
    # ---------- 1. Свежий Codex: установлен, но не запускался (.codex ещё нет) ----------
    t = f"{BASE}/fresh_codex"
    home = f"{t}/user"
    os.makedirs(home)
    env = fake_codex(t)
    rc, out = run(common(t) + ["--harness", "auto", "--target-home", home], env)
    hooks_path = f"{home}/.codex/hooks.json"
    check("fresh codex auto install ok", rc == 0, out)
    check("fresh codex hooks created", os.path.exists(hooks_path), out)
    if os.path.exists(hooks_path):
        j = json.load(open(hooks_path))
        pre = j.get("hooks", {}).get("PreToolUse", [])
        check("fresh codex hook command", any(
            g.get("matcher") == ".*" and any(h.get("command") == f"{t}/bin/agent-guard hook codex" for h in g.get("hooks", []))
            for g in pre), json.dumps(pre))
        check("fresh codex hooks mode 600", stat.S_IMODE(os.stat(hooks_path).st_mode) == 0o600,
              oct(stat.S_IMODE(os.stat(hooks_path).st_mode)))
    check("fresh codex no claude dir", not os.path.exists(f"{home}/.claude"), "")

    raw = open(hooks_path).read()
    n_bak = len([x for x in os.listdir(f"{home}/.codex") if ".bak-" in x])
    rc, out = run(common(t) + ["--harness", "auto", "--target-home", home], env)
    n_bak2 = len([x for x in os.listdir(f"{home}/.codex") if ".bak-" in x])
    check("fresh codex rerun idempotent", rc == 0 and open(hooks_path).read() == raw
          and n_bak2 == n_bak and "уже настроено" in out, out)
    rc, out = run(common(t) + ["--harness", "codex", "--target-home", home], env)
    check("codex rerun explicit idempotent", rc == 0 and open(hooks_path).read() == raw, out)

    # ---------- 2. dry-run на свежем Codex: ничего не создаёт ----------
    t = f"{BASE}/dry_codex"
    home = f"{t}/user"
    os.makedirs(home)
    env = fake_codex(t)
    rc, out = run(["--dry-run", "--home", f"{t}/opt", "--etc", f"{t}/etc", "--bin", f"{t}/bin",
                   "--harness", "auto", "--target-home", home], env)
    check("dry-run fresh codex ok", rc == 0 and "[dry-run]" in out and "будет создан" in out and "hooks.json" in out, out)
    check("dry-run fresh codex ничего не записал", not os.path.exists(f"{t}/opt") and not os.path.exists(f"{t}/etc")
          and not os.path.exists(f"{home}/.codex"), out)

    # ---------- 3. Давно настроенный Claude: правила, чужие хуки, старый agent-guard ----------
    t = f"{BASE}/rich_claude"
    home = f"{t}/user"
    os.makedirs(f"{home}/.claude")
    settings = f"{home}/.claude/settings.json"
    orig = {
        "permissions": {
            "allow": ["Bash(git:*)", "Read(~/projects/**)"],
            "deny": [f"Bash(rm -rf /path{i})" for i in range(50)],
        },
        "env": {"MY_FLAG": "1", "ANTHROPIC_MODEL": "example-model"},
        "model": "opus",
        "statusLine": {"type": "command", "command": "~/bin/statusline.sh"},
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/my-shield/run hook claude", "timeout": 5}]},
                {"matcher": "Edit", "hooks": [{"type": "command", "command": "/opt/agent-guard/bin/agent-guard hook claude", "timeout": 10}]},
                {"matcher": "Write", "hooks": [{"type": "command", "command": "/home/me/bin/audit-write", "timeout": 3},
                                                {"type": "command", "command": "/opt/agent-guard/bin/agent-guard hook claude", "timeout": 10}]},
            ],
            "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/home/me/bin/post-hook"}]}],
            "Stop": [{"hooks": [{"type": "command", "command": "/home/me/bin/stop-hook"}]}],
        },
        "enabledPlugins": {"foo@marketplace": True},
        "extraKnownMarketplaces": {"marketplace": {"source": {"source": "github", "repo": "me/x"}}},
    }
    orig_text = json.dumps(orig, ensure_ascii=False, indent=4) + "\n"
    open(settings, "w").write(orig_text)

    rc, out = run(["--dry-run", "--home", f"{t}/opt", "--etc", f"{t}/etc", "--bin", f"{t}/bin",
                   "--harness", "claude", "--target-home", home])
    check("dry-run rich claude ok", rc == 0 and "[dry-run]" in out and "чужих хуков сохранено: 2" in out, out)
    check("dry-run rich claude не изменил", open(settings).read() == orig_text and not os.path.exists(f"{t}/opt"), out)

    rc, out = run(common(t) + ["--harness", "claude", "--target-home", home])
    check("rich claude install ok", rc == 0, out)
    if rc == 0:
        j = json.load(open(settings))
        pre = j["hooks"]["PreToolUse"]
        cmd_strs = [h.get("command") for g in pre if isinstance(g, dict) for h in g.get("hooks", [])]
        check("rich claude permissions preserved", j["permissions"] == orig["permissions"], "")
        check("rich claude env/model/statusLine preserved",
              all(j[k] == orig[k] for k in ("env", "model", "statusLine", "enabledPlugins", "extraKnownMarketplaces")), "")
        check("rich claude PostToolUse/Stop preserved",
              j["hooks"]["PostToolUse"] == orig["hooks"]["PostToolUse"] and j["hooks"]["Stop"] == orig["hooks"]["Stop"], "")
        check("rich claude foreign hook 'hook claude' preserved", "/opt/my-shield/run hook claude" in cmd_strs, str(cmd_strs))
        check("rich claude foreign audit-write preserved", "/home/me/bin/audit-write" in cmd_strs, str(cmd_strs))
        check("rich claude old agent-guard removed", "/opt/agent-guard/bin/agent-guard hook claude" not in cmd_strs, str(cmd_strs))
        desired = {"matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|PowerShell",
                   "hooks": [{"type": "command", "command": f"{t}/bin/agent-guard hook claude", "timeout": 10}]}
        check("rich claude new guard hook appended once", sum(1 for g in pre if g == desired) == 1, json.dumps(pre))
        check("rich claude settings mode 600", stat.S_IMODE(os.stat(settings).st_mode) == 0o600,
              oct(stat.S_IMODE(os.stat(settings).st_mode)))
        baks = [x for x in os.listdir(f"{home}/.claude") if ".bak-" in x]
        check("rich claude backup exists", len(baks) == 1 and open(f"{home}/.claude/{baks[0]}").read() == orig_text, str(baks))
        raw = open(settings).read()
        n_bak = len(baks)
        rc2, out2 = run(common(t) + ["--harness", "claude", "--target-home", home])
        baks2 = [x for x in os.listdir(f"{home}/.claude") if ".bak-" in x]
        check("rich claude rerun idempotent", rc2 == 0 and open(settings).read() == raw
              and len(baks2) == n_bak and "уже настроено" in out2, out2)

    # ---------- 4. Некорректный JSON / неожиданная структура: файл не трогаем ----------
    for label, content in [("invalid json", "{broken"), ("hooks not object", '{"hooks": []}'),
                           ("PreToolUse not array", '{"hooks": {"PreToolUse": {}}}')]:
        t = f"{BASE}/bad_{label.replace(' ', '_')}"
        home = f"{t}/user"
        os.makedirs(f"{home}/.claude")
        p = f"{home}/.claude/settings.json"
        open(p, "w").write(content)
        rc, out = run(common(t) + ["--harness", "claude", "--target-home", home])
        check(f"bad claude ({label}) aborts, file unchanged", rc != 0 and open(p).read() == content, out)
        check(f"bad claude ({label}) no backup", not any(".bak-" in x for x in os.listdir(f"{home}/.claude")),
              str(os.listdir(f"{home}/.claude")))
        rc, out = run(["--dry-run", "--home", f"{t}/dopt", "--etc", f"{t}/detc", "--bin", f"{t}/dbin",
                       "--harness", "claude", "--target-home", home])
        check(f"bad claude ({label}) dry-run ловит ошибку", rc != 0 and not os.path.exists(f"{t}/dopt"), out)

    # ---------- 5. settings.json — симлинк (dotfiles): цель обновляется, ссылка сохраняется ----------
    t = f"{BASE}/symlink_claude"
    home = f"{t}/user"
    os.makedirs(f"{home}/.claude")
    os.makedirs(f"{t}/dotfiles")
    target = f"{t}/dotfiles/claude-settings.json"
    open(target, "w").write('{\n  "permissions": {"allow": ["Bash(ls:*)"]}\n}\n')
    link = f"{home}/.claude/settings.json"
    os.symlink(target, link)
    orig_sym = open(target).read()
    rc, out = run(common(t) + ["--harness", "claude", "--target-home", home])
    check("symlink claude install ok", rc == 0, out)
    check("symlink preserved", os.path.islink(link) and os.path.realpath(link) == os.path.realpath(target), out)
    if rc == 0:
        j = json.load(open(target))
        check("symlink target updated, permissions kept",
              j.get("permissions") == {"allow": ["Bash(ls:*)"]} and "PreToolUse" in j.get("hooks", {}), json.dumps(j)[:300])
        baks = [x for x in os.listdir(f"{home}/.claude") if ".bak-" in x]
        check("symlink backup in .claude", len(baks) == 1 and open(f"{home}/.claude/{baks[0]}").read() == orig_sym, str(baks))
    # ---------- 6. Новые harness: Copilot CLI, Cursor, Gemini CLI ----------
    t = f"{BASE}/new_harnesses"
    home = f"{t}/user"
    proj = f"{t}/proj"
    os.makedirs(f"{home}/.gemini")
    os.makedirs(f"{proj}/.cursor")
    open(f"{home}/.gemini/settings.json", "w").write('{"theme": "dark"}\n')
    env = dict(BASE_ENV)

    rc, out = run(["--dry-run", "--home", f"{t}/opt", "--etc", f"{t}/etc", "--bin", f"{t}/bin",
                   "--harness", "copilot", "--target-home", home], env)
    check("dry-run copilot ok, nothing written", rc == 0 and "[dry-run]" in out and not os.path.exists(f"{home}/.copilot"), out)

    rc, out = run(common(t) + ["--harness", "copilot", "--target-home", home], env)
    cop = f"{home}/.copilot/hooks/agent-guard.json"
    check("copilot install ok", rc == 0 and os.path.exists(cop), out)
    if os.path.exists(cop):
        j = json.load(open(cop))
        pre = j.get("hooks", {}).get("preToolUse", [])
        check("copilot config schema", j.get("version") == 1 and any(
            h.get("bash") == f"{t}/bin/agent-guard hook copilot" for h in pre
        ), json.dumps(j))
        raw = open(cop).read()
        rc2, out2 = run(common(t) + ["--harness", "copilot", "--target-home", home], env)
        check("copilot rerun idempotent", rc2 == 0 and open(cop).read() == raw and "уже настроено" in out2, out2)

    rc, out = run(common(t) + ["--harness", "cursor", "--target-home", home, "--project", proj], env)
    cur = f"{proj}/.cursor/hooks.json"
    check("cursor project install ok", rc == 0 and os.path.exists(cur), out)
    if os.path.exists(cur):
        j = json.load(open(cur))
        pre = j.get("hooks", {}).get("preToolUse", [])
        check("cursor config schema", j.get("version") == 1 and any(
            h.get("command") == f"{t}/bin/agent-guard hook cursor" and h.get("failClosed") is True for h in pre
        ), json.dumps(j))
        raw = open(cur).read()
        rc2, out2 = run(common(t) + ["--harness", "cursor", "--target-home", home, "--project", proj], env)
        check("cursor rerun idempotent", rc2 == 0 and open(cur).read() == raw and "уже настроено" in out2, out2)

    rc, out = run(common(t) + ["--harness", "gemini", "--target-home", home], env)
    gem = f"{home}/.gemini/settings.json"
    check("gemini install ok", rc == 0 and os.path.exists(gem), out)
    if os.path.exists(gem):
        j = json.load(open(gem))
        bt = j.get("hooks", {}).get("BeforeTool", [])
        check("gemini preserves other settings", j.get("theme") == "dark", json.dumps(j))
        check("gemini config schema", any(
            any(h.get("name") == "agent-guard" and h.get("command") == f"{t}/bin/agent-guard hook gemini"
                for h in g.get("hooks", [])) for g in bt
        ), json.dumps(j))
        raw = open(gem).read()
        rc2, out2 = run(common(t) + ["--harness", "gemini", "--target-home", home], env)
        check("gemini rerun idempotent", rc2 == 0 and open(gem).read() == raw and "уже настроено" in out2, out2)

    # Симметричный invalid JSON для нового harness (copilot) — файл не трогаем
    os.makedirs(f"{home}/.copilot/hooks", exist_ok=True)
    badp = f"{home}/.copilot/hooks/agent-guard.json"
    open(badp, "w").write("{broken")
    rc, out = run(common(t) + ["--harness", "copilot", "--target-home", home], env)
    check("bad copilot json aborts unchanged", rc != 0 and open(badp).read() == "{broken", out)
    # ---------- 7. DeepSeek Harness: нативный плагин (desktop auto-detect, fallback) ----------
    t = f"{BASE}/dsh"
    home = f"{t}/user"
    pdir = f"{home}/.dsh/profiles/desktop"
    os.makedirs(pdir)
    # В профиле уже есть свой bundle и старый мост v0.2.1 — его установщик обязан убрать.
    with open(f"{pdir}/package.json", "w") as f:
        json.dump({
            "name": "dsh-profile-desktop", "private": True, "dependencies": {},
            "dsh": {"profile": {"bundles": ["@deepseek-ai/dsh-official"]}},
        }, f, indent=2)
    patch = f"{pdir}/cordis.patch.yml"
    legacy = (
        "name: base\n\n"
        "# >>> agent-guard dsh-hooks-claude-code >>>\n"
        "- insert:\n"
        "    - id: agent-guard-hooks-claude-code\n"
        "      name: '@deepseek-ai/dsh-hooks-claude-code'\n"
        "      config:\n"
        "        configPath: '/old/dsh-hooks.json'\n"
        "# <<< agent-guard dsh-hooks-claude-code <<<\n\n"
        "custom: keep-me\n"
    )
    open(patch, "w").write(legacy)
    env = dict(BASE_ENV)

    rc, out = run(["--dry-run", "--home", f"{t}/opt", "--etc", f"{t}/etc", "--bin", f"{t}/bin",
                   "--harness", "dsh", "--target-home", home], env)
    check("dry-run dsh ok, nothing written",
          rc == 0 and "[dry-run]" in out and "нативный плагин" in out
          and not os.path.exists(f"{t}/opt/adapters/dsh/package.json")
          and open(patch).read() == legacy
          and "agent-guard-dsh" not in open(f"{pdir}/package.json").read(), out)

    rc, out = run(common(t) + ["--harness", "dsh", "--target-home", home], env)
    plugin = f"{t}/opt/adapters/dsh"
    pkg = f"{pdir}/package.json"
    check("dsh install ok", rc == 0 and os.path.exists(f"{plugin}/lib/index.js")
          and os.path.exists(f"{plugin}/cordis.patch.yml"), out)
    rendered = open(f"{plugin}/cordis.patch.yml").read() if os.path.exists(f"{plugin}/cordis.patch.yml") else ""
    check("dsh plugin patch points to installed wrapper",
          f"binPath: '{t}/bin/agent-guard'" in rendered and "agent-guard-dsh" in rendered
          and "__AGENT_GUARD_BIN__" not in rendered, rendered)
    if os.path.exists(pkg):
        pj = json.load(open(pkg))
        deps = pj.get("dependencies", {})
        bundles = pj.get("dsh", {}).get("profile", {}).get("bundles", [])
        check("dsh profile package.json: link dep + bundle enabled",
              deps.get("agent-guard-dsh") == f"link:{plugin}"
              and "@deepseek-ai/dsh-official" in bundles and "agent-guard-dsh" in bundles, json.dumps(pj))
    link = f"{pdir}/node_modules/agent-guard-dsh"
    check("dsh fallback node_modules link",
          os.path.islink(link) and os.path.realpath(link) == os.path.realpath(plugin), link)
    raw_patch = open(patch).read() if os.path.exists(patch) else ""
    check("dsh legacy bridge removed, user content preserved",
          "dsh-hooks-claude-code" not in raw_patch and raw_patch.startswith("name: base")
          and "custom: keep-me" in raw_patch, raw_patch)
    check("dsh old hooks.json not created", not os.path.exists(f"{t}/etc/dsh-hooks.json"), "")
    # manifest включает файлы плагина
    man = open(f"{t}/etc/manifest.sha256").read() if os.path.exists(f"{t}/etc/manifest.sha256") else ""
    check("dsh plugin files in manifest",
          f"{plugin}/package.json" in man and f"{plugin}/lib/index.js" in man and f"{plugin}/cordis.patch.yml" in man, man)
    # повтор идемпотентен
    pkg_before = open(pkg).read()
    n_bak = len([x for x in os.listdir(pdir) if ".bak-" in x])
    rc2, out2 = run(common(t) + ["--harness", "dsh", "--target-home", home], env)
    n_bak2 = len([x for x in os.listdir(pdir) if ".bak-" in x])
    check("dsh rerun idempotent",
          rc2 == 0 and open(pkg).read() == pkg_before and n_bak2 == n_bak
          and "уже содержит" in out2, out2)
    check("dsh rerun keeps existing node_modules symlink",
          os.path.islink(link) and os.path.realpath(link) == os.path.realpath(plugin)
          and os.path.exists(f"{link}/lib/index.js"), out2)

    # auto-detect: desktop рядом с web — выбран desktop
    t_auto = f"{BASE}/dsh_auto"
    home_auto = f"{t_auto}/user"
    os.makedirs(f"{home_auto}/.dsh/profiles/desktop")
    os.makedirs(f"{home_auto}/.dsh/profiles/web")
    for prof in ("desktop", "web"):
        with open(f"{home_auto}/.dsh/profiles/{prof}/package.json", "w") as f:
            json.dump({"private": True, "dependencies": {},
                       "dsh": {"profile": {"bundles": ["@deepseek-ai/dsh-official"]}}}, f)
    rc, out = run(common(t_auto) + ["--harness", "auto", "--target-home", home_auto], env)
    pj_desktop = json.load(open(f"{home_auto}/.dsh/profiles/desktop/package.json"))
    pj_web = json.load(open(f"{home_auto}/.dsh/profiles/web/package.json"))
    check("dsh auto prefers desktop profile",
          rc == 0 and "agent-guard-dsh" in pj_desktop["dsh"]["profile"]["bundles"]
          and "agent-guard-dsh" not in pj_web["dsh"]["profile"]["bundles"], out)

    # DSH profile отсутствует: плагин скопирован, но не подключён, предупреждение
    t2 = f"{BASE}/dsh_noprofile"
    home2 = f"{t2}/user"
    os.makedirs(home2)
    rc, out = run(common(t2) + ["--harness", "dsh", "--target-home", home2], env)
    check("dsh no profile warns and still copies plugin",
          rc == 0 and os.path.exists(f"{t2}/opt/adapters/dsh/lib/index.js")
          and "профиль" in out and "не найден" in out, out)

    # ---------- 8. merge.ts: backup package.json/конфигов устойчив к занятому/read-only
    # бэкапу, read-only package.json и сохраняет symlink package.json цели ----------
    t_bak = f"{BASE}/merge_backup"
    pdir_bak = f"{t_bak}/profile"
    os.makedirs(pdir_bak)
    merge_ts = os.path.join(ROOT, "src", "merge.ts")
    js = r'''
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readlinkSync, symlinkSync, writeFileSync } from "node:fs"
import path from "node:path"
const { addDshBundleToProfile, removeDshBundleFromProfile } = await import(__MERGE__)
const base = __BASE__
const RealDate = Date
globalThis.Date = class extends RealDate {
  constructor(...a) { if (a.length === 0) super(2026, 0, 2, 3, 4, 5); else super(...a) }
  static now() { return new RealDate(2026, 0, 2, 3, 4, 5).getTime() }
}
const assert = (cond, msg) => { if (!cond) { console.error("ASSERT: " + msg); process.exit(1) } }
const mkProfile = (dir) => {
  mkdirSync(dir, { recursive: true })
  const pkg = path.join(dir, "package.json")
  const text = JSON.stringify({
    name: "dsh-profile-test", private: true, dependencies: {},
    dsh: { profile: { bundles: ["@deepseek-ai/dsh-official"] } },
  }, null, 2) + "\n"
  writeFileSync(pkg, text)
  return { pkg, text }
}
// 1) занятые/read-only кандидаты бэкапа на ту же секунду не мешают: берём следующий суффикс
{
  const { pkg, text } = mkProfile(path.join(base, "busy"))
  const ts = "20260102-030405"
  const b0 = `${pkg}.bak-${ts}`
  const b1 = `${pkg}.bak-${ts}-1`
  writeFileSync(b0, "old-ro-0\n"); chmodSync(b0, 0o444)
  writeFileSync(b1, "old-ro-1\n"); chmodSync(b1, 0o444)
  const r = addDshBundleToProfile(path.dirname(pkg), "/opt/agent-guard/adapters/dsh")
  assert(r.code === 0 && r.changed, "add changed")
  assert(r.backup === `${pkg}.bak-${ts}-2`, "picked next free backup name: " + r.backup)
  assert(readFileSync(r.backup, "utf-8") === text, "backup content original")
  assert(readFileSync(b0, "utf-8") === "old-ro-0\n" && readFileSync(b1, "utf-8") === "old-ro-1\n", "existing backups untouched")
  assert(readFileSync(pkg, "utf-8").includes("agent-guard-dsh"), "package updated")
}
// 2) read-only package.json обновляется (read + backup wx + atomic rename), ошибка понятна
{
  const { pkg, text } = mkProfile(path.join(base, "readonly"))
  chmodSync(pkg, 0o444)
  const r = addDshBundleToProfile(path.dirname(pkg), "/opt/agent-guard/adapters/dsh")
  assert(r.code === 0 && r.changed && r.backup, "readonly pkg updated")
  assert(readFileSync(r.backup, "utf-8") === text, "readonly backup original")
  assert(readFileSync(pkg, "utf-8").includes("agent-guard-dsh"), "readonly pkg content updated")
}
// 3) package.json — symlink (dotfiles): цель обновляется, ссылка сохраняется, бэкап рядом
{
  const dir = path.join(base, "symlink")
  const { pkg, text } = mkProfile(dir)
  const targetDir = path.join(base, "dotfiles")
  mkdirSync(targetDir, { recursive: true })
  const target = path.join(targetDir, "dsh-package.json")
  writeFileSync(target, text)
  const linkPkg = path.join(dir, "package.json")
  writeFileSync(linkPkg, "")
  // заменить обычный файл на symlink
  const { unlinkSync } = await import("node:fs")
  unlinkSync(linkPkg)
  symlinkSync(target, linkPkg)
  const r = addDshBundleToProfile(dir, "/opt/agent-guard/adapters/dsh")
  assert(r.code === 0 && r.changed, "symlink add ok")
  assert(lstatSync(linkPkg).isSymbolicLink() && readlinkSync(linkPkg) === target, "symlink preserved")
  assert(readFileSync(target, "utf-8").includes("agent-guard-dsh"), "symlink target updated")
  assert(path.dirname(r.backup) === dir && readFileSync(r.backup, "utf-8") === text, "backup next to symlink")
  const rr = removeDshBundleFromProfile(dir)
  assert(rr.code === 0 && rr.changed, "symlink remove ok")
  assert(lstatSync(linkPkg).isSymbolicLink() && readFileSync(linkPkg, "utf-8") === text, "symlink restored by remove")
}
console.log("MERGE-BACKUP-OK")
'''.replace("__MERGE__", json.dumps(merge_ts)).replace("__BASE__", json.dumps(t_bak))
    pr = subprocess.run(["bun", "-e", js], text=True, capture_output=True, env=BASE_ENV)
    check("merge backup robust (busy/read-only/symlink)",
          pr.returncode == 0 and "MERGE-BACKUP-OK" in pr.stdout, pr.stdout + pr.stderr)

    # ---------- 9. uninstall/rollback: чужие настройки сохраняются, dry-run ничего не меняет ----------
    t = f"{BASE}/uninstall"
    home = f"{t}/user"
    proj = f"{t}/proj"
    state = f"{t}/state"
    os.makedirs(f"{home}/.claude")
    os.makedirs(f"{home}/.gemini")
    os.makedirs(f"{proj}/.cursor")
    os.makedirs(f"{proj}/.opencode")
    os.makedirs(f"{proj}/.dsh_unused", exist_ok=True)
    dsh_pdir = f"{home}/.dsh/profiles/desktop"
    os.makedirs(dsh_pdir)
    with open(f"{dsh_pdir}/package.json", "w") as f:
        json.dump({
            "name": "dsh-profile-desktop", "private": True, "dependencies": {},
            "dsh": {"profile": {"bundles": ["@deepseek-ai/dsh-official"]}},
        }, f, indent=2)
    # Claude settings — symlink на dotfiles: uninstall должен сохранить symlink и чужие ключи/хуки.
    os.makedirs(f"{t}/dotfiles")
    claude_target = f"{t}/dotfiles/claude-settings.json"
    claude_orig = {
        "model": "opus",
        "permissions": {"allow": ["Bash(git:*)"]},
        "hooks": {"PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/my-shield/run hook claude", "timeout": 5}]},
        ]},
    }
    open(claude_target, "w").write(json.dumps(claude_orig, indent=2) + "\n")
    claude_settings = f"{home}/.claude/settings.json"
    os.symlink(claude_target, claude_settings)
    open(f"{home}/.gemini/settings.json", "w").write('{"theme": "dark"}\n')
    env_uni = dict(BASE_ENV)
    env_uni["XDG_STATE_HOME"] = state

    rc, out = run(common(t) + ["--harness", "all", "--target-home", home, "--project", proj], env_uni)
    check("uninstall scenario install all ok",
          rc == 0 and os.path.exists(f"{t}/opt/src/cli.ts")
          and os.path.exists(f"{proj}/.opencode/plugins/agent-guard.ts")
          and os.path.exists(f"{proj}/.cursor/hooks.json")
          and os.path.exists(f"{t}/bin/agent-guard"), out)
    # журнал/state, который uninstall без --purge должен сохранить
    os.makedirs(f"{state}/agent-guard/logs", exist_ok=True)
    open(f"{state}/agent-guard/logs/guard.log", "w").write('{"test":"keep"}\n')

    n_baks_before = len([x for x in os.listdir(f"{home}/.claude") if ".bak-" in x])
    claude_before = open(claude_settings).read()
    rc, out = run_uninstall(common(t) + ["--dry-run", "--target-home", home, "--project", proj], env_uni)
    check("uninstall dry-run ok and changes nothing",
          rc == 0 and "[dry-run]" in out
          and os.path.exists(f"{t}/opt/src/cli.ts") and os.path.exists(f"{t}/bin/agent-guard")
          and open(claude_settings).read() == claude_before
          and len([x for x in os.listdir(f"{home}/.claude") if ".bak-" in x]) == n_baks_before, out)

    rc, out = run_uninstall(common(t) + ["--target-home", home, "--project", proj], env_uni)
    check("uninstall actual ok", rc == 0, out)
    if rc == 0:
        check("uninstall claude symlink preserved", os.path.islink(claude_settings)
              and os.path.realpath(claude_settings) == os.path.realpath(claude_target), out)
        cj = json.load(open(claude_settings))
        c_pre = cj.get("hooks", {}).get("PreToolUse", [])
        c_cmds = [h.get("command") for g in c_pre if isinstance(g, dict) for h in g.get("hooks", [])]
        check("uninstall claude foreign hook and keys preserved",
              cj.get("model") == "opus" and cj.get("permissions") == {"allow": ["Bash(git:*)"]}
              and c_cmds == ["/opt/my-shield/run hook claude"], json.dumps(cj))
        gj = json.load(open(f"{home}/.gemini/settings.json"))
        check("uninstall gemini other settings preserved, guard hook removed",
              gj.get("theme") == "dark" and "hooks" not in gj, json.dumps(gj))
        check("uninstall opencode plugin removed",
              not os.path.exists(f"{proj}/.opencode/plugins/agent-guard.ts"), "")
        pj = json.load(open(f"{dsh_pdir}/package.json"))
        check("uninstall dsh bundle removed, official preserved, link removed",
              "agent-guard-dsh" not in pj.get("dependencies", {})
              and pj.get("dsh", {}).get("profile", {}).get("bundles", []) == ["@deepseek-ai/dsh-official"]
              and not os.path.lexists(f"{dsh_pdir}/node_modules/agent-guard-dsh"), json.dumps(pj))
        check("uninstall core and bin symlink removed",
              not os.path.exists(f"{t}/opt") and not os.path.lexists(f"{t}/bin/agent-guard"), out)
        check("uninstall default keeps policy and state/logs",
              os.path.exists(f"{t}/etc/policy.json") and os.path.exists(f"{t}/etc/manifest.sha256")
              and os.path.exists(f"{state}/agent-guard/logs/guard.log"), out)

    rc, out = run_uninstall(common(t) + ["--purge", "--target-home", home, "--project", proj], env_uni)
    check("uninstall purge removes policy and state",
          rc == 0 and not os.path.exists(f"{t}/etc") and not os.path.exists(f"{state}/agent-guard"), out)

    # Битый JSON: uninstall не должен удалять ядро, пока хук не снят безопасно.
    t_bad = f"{BASE}/uninstall_bad"
    home_bad = f"{t_bad}/user"
    os.makedirs(home_bad)
    rc, out = run(common(t_bad) + ["--harness", "codex", "--target-home", home_bad])
    bad_codex = f"{home_bad}/.codex/hooks.json"
    check("uninstall bad-json install ok", rc == 0 and os.path.exists(bad_codex), out)
    open(bad_codex, "w").write("{broken")
    rc, out = run_uninstall(common(t_bad) + ["--target-home", home_bad])
    check("uninstall broken json aborts before deleting core",
          rc != 0 and open(bad_codex).read() == "{broken"
          and os.path.exists(f"{t_bad}/opt/src/cli.ts") and os.path.exists(f"{t_bad}/bin/agent-guard"), out)

finally:
    shutil.rmtree(BASE, ignore_errors=True)

print("scenarios:", "OK" if fail == 0 else f"FAILED ({fail})")
raise SystemExit(0 if fail == 0 else 1)
