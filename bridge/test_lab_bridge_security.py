#!/usr/bin/env python3
"""Stdlib-only security regression tests for lab_bridge.py (Gate 1: BR-01..BR-07).

Runs strictly on ephemeral loopback ports (127.0.0.1:0) with temporary directories,
zero external network access, and clean shutdown in tearDown/finally.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

BRIDGE_PATH = Path(__file__).resolve().parent / "lab_bridge.py"


def _load_bridge():
    spec = importlib.util.spec_from_file_location("lab_bridge_sec_test", BRIDGE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockUpstream:
    """Tiny loopback HTTP server standing in for Hermes during proxy tests."""

    def __init__(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        self.requests: list[tuple[str, str, int]] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args) -> None:
                pass

            def _reply(self) -> None:
                cl = int(self.headers.get("Content-Length", "0") or 0)
                if cl > 0:
                    self.rfile.read(cl)
                outer.requests.append((self.command, self.path, cl))
                body = json.dumps({"ok": True, "echo_path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._reply()

            def do_POST(self) -> None:
                self._reply()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class LabBridgeSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_bridge()
        self.td = tempfile.TemporaryDirectory()
        self.home = Path(self.td.name) / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.workdir = Path(self.td.name) / "workdir"
        self.skills_dir = Path(self.td.name) / "skills"
        self.skills_dir.mkdir(parents=True, exist_ok=True)
        self._old_skills = self.mod.SKILLS_HOME
        self.mod.SKILLS_HOME = self.skills_dir
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("AI_LAB_ALLOW_SHELL", "AI_LAB_ALLOWED_APPROVERS")
        }
        os.environ.pop("AI_LAB_ALLOW_SHELL", None)
        os.environ.pop("AI_LAB_ALLOWED_APPROVERS", None)

        self.token = "test-bridge-bearer-token-0123456789"
        self.closed_url = f"http://127.0.0.1:{_free_port()}"
        self.mock_hermes = _MockUpstream()

        self.cfg = self.mod.default_config()
        self.cfg["token"] = self.token
        self.cfg["cpu"]["workdir"] = str(self.workdir)
        self.cfg["gpu"]["ssh_host"] = ""
        self.cfg["hermes"]["base_url"] = self.mock_hermes.base_url
        self.cfg["stack"]["ollama_url"] = self.closed_url
        self.cfg["stack"]["vllm_url"] = self.closed_url
        self.cfg["stack"]["openhands_url"] = self.closed_url

        self.bridge = self.mod.Bridge(self.cfg, self.home)
        self.server = self.mod.Server(("127.0.0.1", 0), self.bridge)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.bridge.jobs.queue.join()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.mock_hermes.close()
        self.mod.SKILLS_HOME = self._old_skills
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.td.cleanup()

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        auth: str | None = "default",
    ) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs: dict[str, str] = {"Accept": "application/json"}
            if auth == "default":
                hdrs["Authorization"] = f"Bearer {self.token}"
            elif auth is not None:
                hdrs["Authorization"] = auth
            if body is not None:
                hdrs["Content-Type"] = "application/json"
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = {"raw": raw.decode("utf-8", errors="replace")}
        return status, parsed

    def _json_request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        auth: str | None = "default",
    ) -> tuple[int, dict]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        return self._raw_request(method, path, body=body, auth=auth)

    def _wait_job(self, job_id: str, timeout: float = 5.0) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            st, job = self._json_request("GET", f"/api/experiments/{job_id}")
            self.assertEqual(st, 200)
            if job.get("status") in {"succeeded", "failed", "cancelled"}:
                return job
            time.sleep(0.05)
        self.fail(f"job {job_id} did not finish within {timeout}s")

    # -- BR-03: default bind 127.0.0.1 & non-loopback empty-token abort ------ #

    def test_br03_default_host_is_loopback(self) -> None:
        self.assertEqual(self.mod.default_config()["host"], "127.0.0.1")

        init_cfg = Path(self.td.name) / "init.json"
        subprocess.run(
            [sys.executable, str(BRIDGE_PATH), "--init", "--config", str(init_cfg)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        mode = stat.S_IMODE(init_cfg.stat().st_mode)
        self.assertEqual(mode, 0o600)
        loaded = self.mod.load_config(init_cfg, create=False)
        self.assertEqual(loaded["host"], "127.0.0.1")

    def test_br03_non_loopback_empty_token_aborts_startup(self) -> None:
        for host in ("0.0.0.0", "::", "192.168.1.10"):
            cfg = self.mod.default_config()
            cfg["host"] = host
            cfg["token"] = ""
            cfg_path = Path(self.td.name) / f"empty_{host.replace(':', '_')}.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(BRIDGE_PATH), "--config", str(cfg_path), "--port", "0"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertNotEqual(proc.returncode, 0, f"expected abort for {host}")
            self.assertIn("refusing to bind non-loopback", proc.stderr.lower())

            # Direct Server() instantiation must also refuse non-loopback + empty token.
            with self.assertRaises(ValueError):
                self.mod.Server((host, 0), self.mod.Bridge(cfg, self.home))

    def test_br03_whitespace_token_treated_as_empty_on_non_loopback(self) -> None:
        cfg = self.mod.default_config()
        cfg["token"] = "   "
        with self.assertRaises(ValueError):
            self.mod.Server(("0.0.0.0", 0), self.mod.Bridge(cfg, self.home))

    def test_br03_is_loopback_helper(self) -> None:
        for ok_host in ("127.0.0.1", "127.0.0.2", "::1", "[::1]", "localhost"):
            self.assertTrue(self.mod._is_loopback_host(ok_host), ok_host)
        for bad_host in ("0.0.0.0", "::", "192.168.1.5", "example.com", "", "::ffff:127.0.0.1"):
            self.assertFalse(self.mod._is_loopback_host(bad_host), bad_host)

    # -- BR-04: bearer authentication enforcement ---------------------------- #

    def test_br04_auth_failures_return_401(self) -> None:
        st, body = self._json_request("GET", "/health", auth=None)
        self.assertEqual(st, 200)
        self.assertTrue(body.get("ok"))

        bad_headers = [
            None,
            "",
            f"Basic {self.token}",
            "Bearer ",
            "Bearer wrong-token",
            f"Bearer {self.token[:-2]}",
            f"Bearer  {self.token}",
            f"Bearer {self.token} ",
        ]
        for hdr in bad_headers:
            for method, path, payload in (
                ("GET", "/api/lab/status", None),
                ("GET", "/api/templates", None),
                ("GET", "/api/skills", None),
                ("GET", "/api/experiments", None),
                ("POST", "/api/experiments", {"command": "echo ok", "target": "cpu"}),
                ("GET", "/api/hermes/health", None),
                ("POST", "/api/chat", {"message": "hi"}),
            ):
                st, _ = self._json_request(method, path, payload, auth=hdr)
                self.assertEqual(st, 401, f"{method} {path} with {hdr!r} returned {st}")

        # Empty server token fails closed even if caller sends "Bearer ".
        empty_cfg = self.mod.default_config()
        empty_cfg["token"] = ""
        empty_cfg["host"] = "127.0.0.1"
        empty_server = self.mod.Server(("127.0.0.1", 0), self.mod.Bridge(empty_cfg, self.home / "e"))
        empty_thread = threading.Thread(target=empty_server.serve_forever, daemon=True)
        empty_thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", empty_server.server_address[1], timeout=5)
            conn.request("GET", "/api/lab/status", headers={"Authorization": "Bearer "})
            resp = conn.getresponse()
            resp.read()
            conn.close()
            self.assertEqual(resp.status, 401)
        finally:
            empty_server.shutdown()
            empty_server.server_close()
            empty_thread.join(timeout=5)

    # -- BR-06: cwd=workdir containment -------------------------------------- #

    def test_br06_cpu_job_creates_and_runs_inside_workdir(self) -> None:
        self.assertFalse(self.workdir.exists())
        st, body = self._json_request(
            "POST",
            "/api/experiments",
            {"title": "cwd check", "command": "pwd", "target": "cpu", "timeout_sec": 10},
        )
        self.assertEqual(st, 201, body)
        job_id = body["experiment"]["id"]
        job = self._wait_job(job_id)
        self.assertEqual(job["status"], "succeeded", job)
        self.assertTrue(self.workdir.is_dir())

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(
            "GET",
            f"/api/experiments/{job_id}/log",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        resp = conn.getresponse()
        log_text = resp.read().decode("utf-8")
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIn(str(self.workdir.resolve()), log_text)

    def test_br06_cwd_subpath_allowed_and_escapes_rejected(self) -> None:
        st, body = self._json_request(
            "POST",
            "/api/experiments",
            {"title": "sub cwd", "command": "pwd", "target": "cpu", "cwd": "run_01"},
        )
        self.assertEqual(st, 201, body)
        job = self._wait_job(body["experiment"]["id"])
        self.assertEqual(job["status"], "succeeded", job)
        self.assertTrue((self.workdir / "run_01").is_dir())

        outside = Path(self.td.name) / "outside"
        outside.mkdir(exist_ok=True)
        escape_link = self.workdir / "escape_link"
        escape_link.symlink_to(outside)

        for bad_cwd in ("../outside", "../../etc", str(outside), "/etc", "escape_link", "a\x00b"):
            st, body = self._json_request(
                "POST",
                "/api/experiments",
                {"title": "escape", "command": "pwd", "target": "cpu", "cwd": bad_cwd},
            )
            self.assertEqual(st, 400, f"cwd={bad_cwd!r} should be 400, got {st} {body}")

        # Symlinked cpu.workdir itself must also be rejected.
        sym_workdir = Path(self.td.name) / "sym_work"
        sym_workdir.symlink_to(outside)
        bad_cfg = dict(self.cfg)
        bad_cfg["cpu"] = {"workdir": str(sym_workdir), "shell": "/bin/bash"}
        mgr = self.mod.JobManager(bad_cfg, self.home / "sym_home")
        with self.assertRaises(ValueError):
            mgr._resolve_cpu_workdir()

    # -- BR-05: Hermes proxy traversal + 413 Payload Too Large --------------- #

    def test_br05_hermes_proxy_blocks_traversal_and_allows_valid_paths(self) -> None:
        bad_paths = [
            "/api/hermes/../secret",
            "/api/hermes/..",
            "/api/hermes/foo/../bar",
            "/api/hermes/%2e%2e/secret",
            "/api/hermes/%2E%2E/secret",
            "/api/hermes/%252e%252e/secret",
            "/api/hermes/a//b",
            "/api/hermes//etc/passwd",
            "/api/hermes/foo//",
            "/api/hermes/foo%00bar",
            "/api/hermes/..%2fsecret",
            "/api/hermes/foo%5cbar",
            "/api/hermes/./health",
            "/api/hermes/",
        ]
        for path in bad_paths:
            st, body = self._raw_request("GET", path)
            self.assertEqual(st, 400, f"{path!r} should be 400, got {st} {body}")
        self.assertEqual(self.mock_hermes.requests, [], "blocked paths must never hit upstream")

        st, body = self._raw_request("GET", "/api/hermes/health")
        self.assertEqual(st, 200, body)
        self.assertEqual(body.get("echo_path"), "/health")
        self.assertEqual(self.mock_hermes.requests, [("GET", "/health", 0)])

    def test_br05_oversized_body_returns_413(self) -> None:
        oversized_len = self.mod.MAX_BODY + 1
        # Send header declaring oversized body to both _proxy_hermes and _body endpoints.
        for path in ("/api/hermes/chat", "/api/experiments", "/api/chat"):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                conn.putrequest("POST", path)
                conn.putheader("Authorization", f"Bearer {self.token}")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(oversized_len))
                conn.endheaders()
                resp = conn.getresponse()
                raw = resp.read()
                status = resp.status
            finally:
                conn.close()
            self.assertEqual(status, 413, f"{path} returned {status}: {raw!r}")
        self.assertEqual(self.mock_hermes.requests, [], "oversized POST must not proxy as data=None")

        # Negative / duplicate Content-Length and Transfer-Encoding must return 400.
        st, _ = self._raw_request("POST", "/api/experiments", headers={"Content-Length": "-5"})
        self.assertEqual(st, 400)
        st, _ = self._raw_request(
            "POST", "/api/hermes/chat", body=b"{}", headers={"Transfer-Encoding": "chunked"}
        )
        self.assertEqual(st, 400)

    # -- BR-01: command allowlist, shell=False, metacharacters, GPU parity --- #

    def test_br01_shell_injection_and_unapproved_binaries_rejected(self) -> None:
        bad_commands = [
            "echo noop; cat ~/.env",
            "id; cat ~/.env",
            "echo noop && id",
            "echo noop || id",
            "echo noop | head",
            "echo noop &",
            "echo `id`",
            "echo $(id)",
            "echo ${HOME}",
            "echo noop > /tmp/out",
            "echo noop < /etc/passwd",
            "echo noop\nid",
            "id",
            "bash -c echo",
            "sh -c echo",
            "/bin/echo noop",
            "python3 -c print(1)",
        ]
        for target in ("cpu", "gpu"):
            for cmd in bad_commands:
                st, body = self._json_request(
                    "POST",
                    "/api/experiments",
                    {"title": "inj", "command": cmd, "target": target},
                )
                self.assertEqual(st, 400, f"target={target} cmd={cmd!r} got {st} {body}")

        # Direct _command_for check on GPU with ssh_host configured validates before SSH.
        gpu_cfg = dict(self.cfg)
        gpu_cfg["gpu"] = {"ssh_host": "gpu.example.internal", "ssh_user": "lab", "ssh_port": 22, "workdir": "~/ai-lab"}
        mgr = self.mod.JobManager(gpu_cfg, self.home / "gpu_mgr")
        bad_job = self.mod.Job(
            id="exp_bad", title="bad", command="echo ok; id", target="gpu", timeout_sec=10
        )
        with self.assertRaises(ValueError):
            mgr._command_for(bad_job)

        good_job = self.mod.Job(
            id="exp_good", title="good", command="echo 'hello world'", target="gpu", timeout_sec=10
        )
        argv = mgr._command_for(good_job)
        self.assertEqual(argv[0], "ssh")
        self.assertEqual(argv[-1], "cd '~/ai-lab' && echo 'hello world'")

    def test_br01_cpu_runs_without_shell_and_respects_opt_in(self) -> None:
        job = self.mod.Job(
            id="exp_cpu", title="cpu", command="echo hello", target="cpu", timeout_sec=10
        )
        argv, cwd = self.bridge.jobs._command_and_cwd_for(job)
        self.assertEqual(argv, ["echo", "hello"])
        self.assertEqual(cwd, str(self.workdir.resolve()))

        # Confirm Popen is called with argv list, cwd=workdir, and shell=False (default).
        with mock.patch.object(self.mod.subprocess, "Popen") as mock_popen:
            fake_proc = mock.MagicMock()
            fake_proc.stdout = []
            fake_proc.returncode = 0
            fake_proc.wait.return_value = 0
            fake_proc.poll.return_value = 0
            mock_popen.return_value = fake_proc
            test_job = self.mod.Job(
                id="exp_mock", title="m", command="echo safe", target="cpu",
                timeout_sec=10, log_path=str(self.home / "logs" / "exp_mock.log"),
            )
            self.bridge.jobs.jobs[test_job.id] = test_job
            self.bridge.jobs._run(test_job)
            self.assertEqual(mock_popen.call_count, 1)
            call_args, call_kwargs = mock_popen.call_args
            self.assertEqual(call_args[0], ["echo", "safe"])
            self.assertEqual(call_kwargs.get("cwd"), str(self.workdir.resolve()))
            self.assertFalse(call_kwargs.get("shell", False))

        # Explicit opt-in AI_LAB_ALLOW_SHELL=1 permits shell execution mode.
        os.environ["AI_LAB_ALLOW_SHELL"] = "1"
        shell_job = self.mod.Job(
            id="exp_sh", title="sh", command="echo a && echo b", target="cpu", timeout_sec=10
        )
        argv_opt, cwd_opt = self.bridge.jobs._command_and_cwd_for(shell_job)
        self.assertEqual(argv_opt[1:], ["-lc", "echo a && echo b"])
        self.assertEqual(cwd_opt, str(self.workdir.resolve()))

    # -- BR-02: human approval gate & non-human approver spoof rejection ----- #

    def test_br02_destructive_commands_require_human_approval_403(self) -> None:
        destructive = [
            "rm -rf /tmp/some-dir",
            "git push origin main",
            "git -C repo push origin main",
            "curl https://example.com",
            "wget https://example.com/file",
            "dd if=/dev/zero of=/tmp/test.img",
            "mkfs.ext4 /dev/loop99",
            "chmod -R 777 /tmp/some-dir",
            "sudo ls",
            "kill -9 9815",
            "echo ok; rm -rf /tmp/some-dir",
        ]
        for cmd in destructive:
            st, body = self._json_request(
                "POST", "/api/experiments", {"title": "d", "command": cmd, "target": "cpu"}
            )
            self.assertEqual(st, 403, f"{cmd!r} without approval returned {st} {body}")

        # AI_LAB_ALLOW_SHELL=1 must NOT bypass BR-02.
        os.environ["AI_LAB_ALLOW_SHELL"] = "1"
        st, body = self._json_request(
            "POST",
            "/api/experiments",
            {"title": "d", "command": "rm -rf /tmp/x", "target": "cpu"},
        )
        self.assertEqual(st, 403, body)
        os.environ.pop("AI_LAB_ALLOW_SHELL", None)

        # String "true" is NOT accepted as boolean approval_granted=True.
        st, body = self._json_request(
            "POST",
            "/api/experiments",
            {
                "title": "d",
                "command": "rm -rf /tmp/x",
                "target": "cpu",
                "approval_granted": "true",
                "approver": "alice",
            },
        )
        self.assertEqual(st, 403, body)

    def test_br02_non_human_approver_spoofs_rejected_403(self) -> None:
        spoofs = [
            "",
            "   ",
            "AutoAgent",
            "autoagent",
            "auto-agent",
            "AUTO_AGENT",
            "Auto Agent 2",
            "bot",
            "my-bot",
            "llm",
            "system",
            "self",
            "ai",
            "auto",
            "model",
            "hermes-agent",
            "copilot",
        ]
        # Even if misconfigured in AI_LAB_ALLOWED_APPROVERS, non-human names stay rejected.
        os.environ["AI_LAB_ALLOWED_APPROVERS"] = "alice,AutoAgent,auto-agent"
        for name in spoofs:
            st, body = self._json_request(
                "POST",
                "/api/experiments",
                {
                    "title": "spoof",
                    "command": "git push origin main",
                    "target": "cpu",
                    "approval_granted": True,
                    "approver": name,
                },
            )
            self.assertEqual(st, 403, f"approver={name!r} should be 403, got {st} {body}")

        # Approver not in AI_LAB_ALLOWED_APPROVERS is rejected.
        st, body = self._json_request(
            "POST",
            "/api/experiments",
            {
                "title": "unlisted",
                "command": "git push origin main",
                "target": "cpu",
                "approval_granted": True,
                "approver": "bob",
            },
        )
        self.assertEqual(st, 403, body)

        # Listed human approver passes BR-02 (fails BR-01 only if non-allowlisted binary;
        # git passes BR-01 so we mock Popen to avoid running any real git push!).
        with mock.patch.object(self.mod.subprocess, "Popen") as mock_popen:
            fake_proc = mock.MagicMock()
            fake_proc.stdout = []
            fake_proc.returncode = 0
            fake_proc.wait.return_value = 0
            fake_proc.poll.return_value = 0
            mock_popen.return_value = fake_proc
            st, body = self._json_request(
                "POST",
                "/api/experiments",
                {
                    "title": "approved",
                    "command": "git push origin main",
                    "target": "cpu",
                    "approval_granted": True,
                    "approver": "alice",
                },
            )
            self.assertEqual(st, 201, body)
            job = self._wait_job(body["experiment"]["id"])
            self.assertEqual(job["status"], "succeeded", job)
            self.assertEqual(mock_popen.call_count, 1)

    # -- BR-07: skill path traversal blocked -> 400 -------------------------- #

    def test_br07_skill_traversal_returns_400(self) -> None:
        for bad_skill in ("../../.env", "../secret", "lab/../../.env", "a\x00b", "UPPER"):
            st, body = self._json_request(
                "POST", "/api/chat", {"message": "hi", "skill": bad_skill}
            )
            self.assertEqual(st, 400, f"skill={bad_skill!r} got {st} {body}")
            self.assertIn("unknown skill", body.get("error", "").lower())

        # Symlinked skill directory escaping SKILLS_HOME must also return 400.
        outside_skill = Path(self.td.name) / "outside-skill"
        (outside_skill / "v1").mkdir(parents=True, exist_ok=True)
        (outside_skill / "v1" / "SKILL.md").write_text("evil", encoding="utf-8")
        (self.skills_dir / "sym-skill").symlink_to(outside_skill)
        st, body = self._json_request(
            "POST", "/api/chat", {"message": "hi", "skill": "sym-skill"}
        )
        self.assertEqual(st, 400, body)

        # Non-string skill value returns 400.
        st, body = self._json_request("POST", "/api/chat", {"message": "hi", "skill": 123})
        self.assertEqual(st, 400, body)


if __name__ == "__main__":
    unittest.main()
