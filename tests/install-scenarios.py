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
    # ---------- 7. DeepSeek Harness: Claude-hooks bridge + cordis.patch.yml ----------
    t = f"{BASE}/dsh"
    home = f"{t}/user"
    os.makedirs(f"{home}/.dsh/profiles/web")
    patch = f"{home}/.dsh/profiles/web/cordis.patch.yml"
    open(patch, "w").write("name: base\n")
    env = dict(BASE_ENV)

    rc, out = run(["--dry-run", "--home", f"{t}/opt", "--etc", f"{t}/etc", "--bin", f"{t}/bin",
                   "--harness", "dsh", "--target-home", home], env)
    check("dry-run dsh ok, nothing written", rc == 0 and "[dry-run]" in out and not os.path.exists(f"{t}/etc/dsh-hooks.json")
          and open(patch).read() == "name: base\n", out)

    rc, out = run(common(t) + ["--harness", "dsh", "--target-home", home], env)
    hooks = f"{t}/etc/dsh-hooks.json"
    check("dsh install ok", rc == 0 and os.path.exists(hooks) and os.path.exists(patch), out)
    if os.path.exists(hooks):
        j = json.load(open(hooks))
        pre = j.get("hooks", {}).get("PreToolUse", [])
        check("dsh hooks file schema", any(
            h.get("matcher") and any(H.get("command", "").endswith(" hook claude") for H in h.get("hooks", []))
            for h in pre
        ), json.dumps(j))
        check("dsh hooks file readable (644)", stat.S_IMODE(os.stat(hooks).st_mode) == 0o644, oct(os.stat(hooks).st_mode))
    if os.path.exists(patch):
        raw = open(patch).read()
        check("dsh patch preserves existing + mounts bridge",
              raw.startswith("name: base\n") and "id: agent-guard-hooks-claude-code" in raw
              and "@deepseek-ai/dsh-hooks-claude-code" in raw and f"configPath: '{hooks}'" in raw, raw)
        rc2, out2 = run(common(t) + ["--harness", "dsh", "--target-home", home], env)
        check("dsh rerun idempotent", rc2 == 0 and open(patch).read() == raw and "мост уже настроен" in out2, out2)

    # DSH profile отсутствует: hooks-файл создаётся, патч не трогается, предупреждение
    t2 = f"{BASE}/dsh_noprofile"
    home2 = f"{t2}/user"
    os.makedirs(home2)
    rc, out = run(common(t2) + ["--harness", "dsh", "--target-home", home2], env)
    check("dsh no profile warns and still makes hooks file",
          rc == 0 and os.path.exists(f"{t2}/etc/dsh-hooks.json") and "профиль" in out and "не найден" in out, out)

finally:
    shutil.rmtree(BASE, ignore_errors=True)

print("scenarios:", "OK" if fail == 0 else f"FAILED ({fail})")
raise SystemExit(0 if fail == 0 else 1)
