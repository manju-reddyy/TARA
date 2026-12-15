"""Advanced authorization controls for TARA, mixed into TaraCore.

Each control can only make a decision STRICTER than the policy alone; none of them can grant
anything a human or the policy did not. State that must survive a restart lives in TaraCore's
State file (under ~/tara, which the agent may not touch).

  1. Execution-bound authorization  - a grant is bound to the target's state at approval time;
                                      if the target (or the file behind it) changed, the grant fails.
  2. Multi-agent delegation         - an agent can hand a sub-agent only a subset of its own
                                      tools, budget and time; spend is charged up the whole chain.
  3. Cumulative risk controls       - individually permitted actions are summed over a window
                                      (count, amount or risk score) and escalated past a limit.
  4. (MCP authorization gateway     - see mcp_gateway.py)
  5. Zero standing privilege        - listed tools have no standing access: they need a
                                      time-limited, task-bound lease from the human.
  6. Real-time revocation           - withdraw an agent's, job's or session's authority at once,
                                      including grants already issued but not yet used.
  7. Verifiable execution receipts  - a signed record of what actually ran, linked to the
                                      authorization that allowed it (or flagged if none did).
  8. Independent approval device    - an enrolled device signs the exact request with a key the
                                      agent never sees, so the agent cannot impersonate the approver.
  9. Emergency containment          - revoke + quarantine a compromised agent/session; automatic
                                      tripwires; only the human at the laptop can release it.
 10. Policy simulation              - evaluate a candidate policy against a set of actions, or run
                                      it in shadow mode alongside the live one, before enforcing it.
"""
import collections
import fnmatch
import hashlib
import json
import os
import secrets
import time

RISK_WEIGHT = {"low": 1, "medium": 3, "high": 8, "critical": 20}
SCOPE_KINDS = ("agent", "job", "session")
HUMAN_CHANNELS = ("laptop-window",)        # where enrollment / release / root registration may come from
MAX_EXEC_INDEX = 500                        # authorizations remembered per session for receipts


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _file_digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def target_fingerprint(tool_input, path_keys, cwd=None, extra=None):
    """A fingerprint of what an action will actually touch: each path resolved through symlinks
    plus the file's content hash (or absent/dir), and any caller-supplied state (e.g. the version
    of a payee list). Empty when there is nothing to bind."""
    items = target_items(tool_input, path_keys, cwd)
    if extra not in (None, "", {}):
        items.append(["state", _canonical(extra)])
    return hashlib.sha256(_canonical(items).encode()).hexdigest() if items else ""


def target_items(tool_input, path_keys, cwd=None):
    """[[key, resolved_path, state], ...] for each path the action names."""
    items = []
    for k in path_keys:
        if not tool_input.get(k):
            continue
        p = os.path.expandvars(os.path.expanduser(str(tool_input[k])))
        if cwd and not os.path.isabs(p):
            p = os.path.join(cwd, p)
        real = os.path.realpath(p)
        try:
            if os.path.isfile(real):
                state = "file:" + _file_digest(real)
            elif os.path.isdir(real):
                state = "dir"
            elif os.path.lexists(real):
                state = "other"
            else:
                state = "absent"
        except OSError:
            state = "unreadable"
        items.append([k, os.path.normcase(real).replace("\\", "/"), state])
    return items


class ExecutionRefused(Exception):
    pass


def bound_write(real_path, expected_state, data, before_write=None):
    """Write `data` to the file TARA approved, verifying the approval THROUGH THE SAME OPEN HANDLE
    that performs the write, so nothing can change between the final check and execution:
      - expected 'absent': create exclusively (fails if anything appeared at the path);
      - expected 'file:<sha256>': refuse a symlink, open the file, confirm the handle refers to
        the same file the path did (inode/device), hash the contents through the handle, and only
        then truncate and write through that handle. Renaming or replacing the path afterwards
        cannot redirect the write, and a content change before the check is caught by the hash.
    Returns the SHA-256 that was verified (or 'absent')."""
    flags = os.O_BINARY if hasattr(os, "O_BINARY") else 0
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if expected_state == "absent":
        try:
            fd = os.open(real_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags | nofollow, 0o644)
        except FileExistsError:
            raise ExecutionRefused("something was created at the target after approval")
        verified = "absent"
    elif expected_state.startswith("file:"):
        try:
            st_path = os.lstat(real_path)
        except FileNotFoundError:
            raise ExecutionRefused("the target was removed after approval")
        if os.path.islink(real_path):
            raise ExecutionRefused("the target became a symlink after approval")
        fd = os.open(real_path, os.O_RDWR | flags | nofollow)
        try:
            st_fd = os.fstat(fd)
            if (st_fd.st_ino, st_fd.st_dev) != (st_path.st_ino, st_path.st_dev):
                raise ExecutionRefused("the target was swapped while it was being opened")
            h = hashlib.sha256()
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                h.update(chunk)
            verified = h.hexdigest()
            if "file:" + verified != expected_state:
                raise ExecutionRefused("the target's contents changed after approval")
        except BaseException:
            os.close(fd)
            raise
    else:
        raise ExecutionRefused(f"cannot execute a bound write against a target that is '{expected_state}'")
    try:
        if before_write:
            before_write()                     # test hook: an attacker acting after the final check
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    return verified


def tools_covered(child_patterns, parent_patterns):
    """Every child tool pattern must be matched (as a literal) by some parent pattern, so a child
    can never name a tool, or a wildcard, broader than what its parent holds."""
    return bool(child_patterns) and all(
        any(fnmatch.fnmatchcase(c, p) for p in parent_patterns) for c in child_patterns)


class AdvancedControls:
    """Mixin for TaraCore. Expects: self.state, self.policy, self._cv, self._requests, self._log,
    self.on_alert, self.signer, self._window(), amount_of(), matches()."""

    def _init_controls(self):
        d = self.state.data
        for key, default in (("agents", {}), ("leases", {}), ("cumulative", []),
                             ("revoked", {k: {} for k in SCOPE_KINDS}), ("tripwire", [])):
            d.setdefault(key, default)
        for k in SCOPE_KINDS:
            d["revoked"].setdefault(k, {})
        self._exec_index = collections.defaultdict(collections.OrderedDict)
        self.executions_path = os.path.join(os.path.dirname(self.audit.path), "executions.jsonl")
        for a in self.policy.doc.get("agents") or []:         # root agents declared by the human in policy
            if a.get("id") and a["id"] not in d["agents"]:
                self._put_agent(a["id"], None, a.get("tools") or ["*"], a.get("budget"),
                                a.get("minutes"), 0, via="policy")
        self.state.save()

    # ------------------------------------------------------------------------------------------
    # 6 + 9. Revocation and containment
    # ------------------------------------------------------------------------------------------

    def _scope_blocked(self, agent, job_id, session_id):
        """(rule, reason) if any of this action's scopes has been revoked or contained."""
        rv = self.state.data["revoked"]
        for kind, value in (("agent", agent), ("job", job_id), ("session", session_id)):
            info = rv[kind].get(value) if value else None
            if info:
                what = "contained" if info.get("contained") else "revoked"
                return (f"{kind} {what}", f"TARA: {kind} '{value}' was {what} ({info.get('reason', '')}); "
                        "nothing it requests can run until the human releases it")
        a = self.state.data["agents"].get(agent)        # a revoked ancestor revokes its whole subtree
        while a and a.get("parent"):
            info = rv["agent"].get(a["parent"])
            if info:
                return ("agent revoked", f"TARA: parent agent '{a['parent']}' was revoked; "
                        "its delegated agents lost their authority too")
            a = self.state.data["agents"].get(a["parent"])
        return None

    def revoke(self, kind, value, reason="revoked", via="voice", contained=False):
        """Withdraw authority immediately: future requests are denied, pending ones are denied,
        and grants already issued but not yet used are rejected at consume time."""
        if kind not in SCOPE_KINDS or not value:
            return {"ok": False, "reason": f"kind must be one of {SCOPE_KINDS} with a value"}
        with self._cv:
            self.state.data["revoked"][kind][value] = {"reason": str(reason)[:200], "at": time.time(),
                                                       "via": via, "contained": bool(contained)}
            denied = []
            for r in self._requests.values():
                if r.status != "pending":
                    continue
                if (kind == "agent" and (r.agent == value or value in self._ancestors(r.agent))) or \
                        (kind == "job" and r.job_id == value) or (kind == "session" and r.session_id == value):
                    r.status = "denied"
                    denied.append(r.request_id)
            ended = []
            for lid, lease in self.state.data["leases"].items():
                if not lease.get("revoked") and (kind == "job" and lease["job"] == value):
                    lease["revoked"] = True
                    ended.append(lid)
            self.state.save()
            self._log({"event": "contain" if contained else "revoke", "via": via, "scope": kind,
                       "value": value, "reason": str(reason)[:200], "denied_pending": denied,
                       "leases_ended": ended, "result": "contained" if contained else "revoked"})
            self._cv.notify_all()
        return {"ok": True, "denied_pending": denied, "leases_ended": ended}

    def contain(self, kind, value, reason="contained", via="voice"):
        """Emergency containment of a (possibly compromised) agent, job or session. Enforced by
        TARA at authorize and consume time, so it does not depend on the agent cooperating."""
        r = self.revoke(kind, value, reason, via=via, contained=True)
        if r.get("ok"):
            self.on_alert(f"TARA CONTAINED {kind} '{value}': {reason}")
        return r

    def release(self, kind, value, via):
        """Only the human at the laptop window can lift a revocation or containment."""
        if via not in HUMAN_CHANNELS:
            return {"ok": False, "reason": "release only from the TARA window on the laptop"}
        with self._cv:
            had = self.state.data["revoked"].get(kind, {}).pop(value, None)
            self.state.data["tripwire"] = [t for t in self.state.data["tripwire"]
                                           if t.get(kind) != value]
            self.state.save()
        if had:
            self._log({"event": "release", "via": via, "scope": kind, "value": value, "result": "released"})
        return {"ok": bool(had)}

    def contained_scopes(self):
        return [{"kind": k, "value": v, **info} for k in SCOPE_KINDS
                for v, info in self.state.data["revoked"][k].items()]

    def _tripwire(self, agent, job_id, session_id, rule):
        """Automatic containment: too many denials from one session in a short window means the
        agent is probing (or has been hijacked). Thresholds come from policy 'containment'."""
        cfg = self.policy.doc.get("containment") or {}
        auto = cfg.get("auto") or {}
        if not auto or not session_id:
            return
        now = time.time()
        protected = rule.startswith("protected")
        with self._cv:
            self.state.data["tripwire"].append({"session": session_id, "agent": agent, "job": job_id,
                                                "protected": protected, "at": now})
            keep = now - 86400
            self.state.data["tripwire"] = [t for t in self.state.data["tripwire"] if t["at"] > keep]
            since = now - self._window(auto.get("per", "minute"))
            mine = [t for t in self.state.data["tripwire"] if t["session"] == session_id and t["at"] > since]
            self.state.save()
        over_denials = auto.get("denials") and len(mine) >= int(auto["denials"])
        over_protected = auto.get("protected_attempts") and \
            sum(1 for t in mine if t["protected"]) >= int(auto["protected_attempts"])
        if (over_denials or over_protected) and not self.state.data["revoked"]["session"].get(session_id):
            why = (f"{sum(1 for t in mine if t['protected'])} protected-resource attempts" if over_protected
                   else f"{len(mine)} denied actions") + f" within a {auto.get('per', 'minute')}"
            self.contain("session", session_id, f"automatic tripwire: {why}", via="tripwire")

    # ------------------------------------------------------------------------------------------
    # 2. Multi-agent delegation
    # ------------------------------------------------------------------------------------------

    def _put_agent(self, agent_id, parent, tools, budget, minutes, depth, via):
        self.state.data["agents"][agent_id] = {
            "parent": parent, "tools": list(tools), "budget": None if budget is None else float(budget),
            "spent": 0.0, "expires": (time.time() + float(minutes) * 60) if minutes else None,
            "depth": depth, "via": via, "at": time.time()}

    def _ancestors(self, agent_id):
        out, a = [], self.state.data["agents"].get(agent_id)
        while a and a.get("parent"):
            out.append(a["parent"])
            a = self.state.data["agents"].get(a["parent"])
        return out

    def _chain(self, agent_id):
        """The agent and all its ancestors, nearest first."""
        return [x for x in [agent_id] + self._ancestors(agent_id) if x in self.state.data["agents"]]

    def _agent_remaining(self, agent_id):
        """Smallest remaining budget along the chain (None = unlimited)."""
        rem = None
        for aid in self._chain(agent_id):
            a = self.state.data["agents"][aid]
            if a["budget"] is not None:
                left = a["budget"] - a["spent"]
                rem = left if rem is None else min(rem, left)
        return rem

    def _agent_expiry(self, agent_id):
        exps = [self.state.data["agents"][a]["expires"] for a in self._chain(agent_id)
                if self.state.data["agents"][a]["expires"]]
        return min(exps) if exps else None

    def register_agent(self, agent_id, tools, budget=None, minutes=None, via="laptop-window"):
        """A root agent's authority is set by the human (laptop window or policy), never by an agent."""
        if via not in HUMAN_CHANNELS + ("policy",):
            return {"ok": False, "reason": "root agents are registered only by the human"}
        with self._cv:
            self._put_agent(agent_id, None, tools or ["*"], budget, minutes, 0, via)
            self.state.save()
        self._log({"event": "agent_register", "via": via, "agent": agent_id, "tools": list(tools or ["*"]),
                   "budget": budget, "minutes": minutes, "result": "registered"})
        return {"ok": True}

    def delegate(self, parent_id, child_id, tools, budget=None, minutes=None):
        """Hand a sub-agent a SUBSET of the parent's authority. Rejects anything broader: extra
        tools, a wildcard the parent lacks, more budget than the parent has left, a longer life
        than the parent's, too deep a chain, or reusing an existing agent id (which could be
        used to overwrite a narrower grant with a broader one)."""
        def no(reason):
            self._log({"event": "delegate", "parent": parent_id, "child": child_id, "tools": list(tools or []),
                       "budget": budget, "result": "rejected", "reason": reason})
            return {"ok": False, "reason": reason}

        agents = self.state.data["agents"]
        max_depth = int((self.policy.doc.get("delegation") or {}).get("max_depth", 3))
        with self._cv:
            parent = agents.get(parent_id)
            if not parent:
                return no("parent agent is not registered")
            if not child_id or child_id in agents:
                return no("child agent id is missing or already exists")
            if child_id == parent_id or child_id in self._ancestors(parent_id):
                return no("delegation cycle")
            if self._scope_blocked(parent_id, None, None):
                return no("parent agent is revoked")
            p_exp = self._agent_expiry(parent_id)
            if p_exp and p_exp <= time.time():
                return no("parent agent's authority has expired")
            if parent["depth"] + 1 > max_depth:
                return no(f"delegation chain deeper than {max_depth}")
            for aid in self._chain(parent_id):          # covered by EVERY ancestor, not only the parent
                if not tools_covered(tools or [], agents[aid]["tools"]):
                    return no(f"requested tools exceed what '{aid}' holds")
            remaining = self._agent_remaining(parent_id)
            if remaining is not None:
                if budget is None:
                    budget = remaining                  # a child of a budgeted parent is budgeted too
                if float(budget) > remaining:
                    return no(f"requested budget {float(budget):,.2f} exceeds the parent's remaining "
                              f"{remaining:,.2f}")
            if budget is not None and float(budget) < 0:
                return no("negative budget")
            child_exp = time.time() + float(minutes) * 60 if minutes else None
            if p_exp and (child_exp is None or child_exp > p_exp):
                child_exp = p_exp                       # never outlives its parent
            self._put_agent(child_id, parent_id, tools, budget, None, parent["depth"] + 1, via="delegation")
            agents[child_id]["expires"] = child_exp
            self.state.save()
        self._log({"event": "delegate", "parent": parent_id, "child": child_id, "tools": list(tools),
                   "budget": budget, "expires": child_exp, "result": "delegated"})
        return {"ok": True, "agent": child_id, "budget": budget, "expires": child_exp}

    def _delegation_check(self, agent, tool_name, amount):
        """(rule, reason) when a registered agent asks for something outside its delegated
        authority; None for agents that are not registered (governed by policy alone)."""
        if agent not in self.state.data["agents"]:
            return None
        exp = self._agent_expiry(agent)
        if exp and exp <= time.time():
            return "delegation expired", f"TARA: agent '{agent}''s delegated authority has expired"
        for aid in self._chain(agent):
            if not any(fnmatch.fnmatchcase(tool_name, p) for p in self.state.data["agents"][aid]["tools"]):
                return "outside delegated authority", \
                    f"TARA: '{tool_name}' is outside the authority delegated to '{agent}' (by '{aid}')"
        rem = self._agent_remaining(agent)
        if amount and rem is not None and amount > rem + 1e-9:
            return "over delegated budget", \
                f"TARA: ${amount:,.2f} exceeds the ${max(0, rem):,.2f} left in '{agent}''s delegated budget"
        return None

    def _approval_recheck(self, req):
        """Limits that even a human approval may not exceed, re-checked at approval time."""
        rem = self._agent_remaining(req.agent) if req.agent in self.state.data["agents"] else None
        if req.charge and rem is not None and req.charge > rem + 1e-9:
            return f"over delegated budget (${max(0, rem):,.2f} left for '{req.agent}')"
        now = time.time()
        rules = {c["name"]: c for c in self.policy.doc.get("cumulative") or []}
        for con in req.contributions:
            c = rules.get(con["name"])
            if not c or c.get("over", "approve") != "deny":
                continue
            since = now - self._window(c.get("per", "hour"))
            used = sum(e["value"] for e in self.state.data["cumulative"]
                       if e["name"] == con["name"] and e["key"] == con["key"] and e["at"] > since)
            if used + con["value"] > float(c.get("max", 0)):
                return f"cumulative limit '{con['name']}' would be exceeded"
        return None

    def _charge_chain(self, agent, amount):
        if not amount or agent not in self.state.data["agents"]:
            return
        for aid in self._chain(agent):
            self.state.data["agents"][aid]["spent"] += float(amount)
        self.state.save()

    # ------------------------------------------------------------------------------------------
    # 3. Cumulative risk controls
    # ------------------------------------------------------------------------------------------

    def _cum_key(self, scope, agent, job_id, session_id):
        return {"session": session_id, "agent": agent, "job": job_id, "global": "*"}.get(scope, session_id)

    def _cumulative_check(self, agent, job_id, session_id, tool_name, tool_input, decision, rule, risk):
        """Sum what this scope has already been permitted in the window and add this action.
        Past the limit, an allowed action needs approval (or is denied, per the policy).
        Returns (decision, rule, risk, contributions)."""
        contributions = []
        if decision not in ("allow", "approve"):
            return decision, rule, risk, contributions
        now = time.time()
        for c in self.policy.doc.get("cumulative") or []:
            if not self.matches(tool_name, c.get("tools") or ["*"]):
                continue
            measure = c.get("measure", "count")
            value = (1.0 if measure == "count" else self.amount_of(tool_input) if measure == "amount"
                     else float(RISK_WEIGHT.get(risk, 3)))
            if value <= 0:
                continue
            key = self._cum_key(c.get("scope", "session"), agent, job_id, session_id)
            since = now - self._window(c.get("per", "hour"))
            used = sum(e["value"] for e in self.state.data["cumulative"]
                       if e["name"] == c["name"] and e["key"] == key and e["at"] > since)
            contributions.append({"name": c["name"], "key": key, "value": value})
            if used + value > float(c.get("max", 0)):
                over = c.get("over", "approve")
                why = (f"cumulative limit '{c['name']}' exceeded "
                       f"({used + value:g} > {float(c.get('max', 0)):g} {measure} per {c.get('per', 'hour')})")
                if over == "deny":
                    return "deny", why, "critical", contributions
                if decision == "allow":
                    decision, rule, risk = "approve", why, "high" if RISK_WEIGHT.get(risk, 3) < 8 else risk
                else:
                    rule = why
        return decision, rule, risk, contributions

    def _record_cumulative(self, contributions):
        if not contributions:
            return
        now = time.time()
        keep = now - 8 * 86400
        self.state.data["cumulative"] = [e for e in self.state.data["cumulative"] if e["at"] > keep] + \
            [{**c, "at": now} for c in contributions]
        self.state.save()

    # ------------------------------------------------------------------------------------------
    # 5. Zero standing privilege (task leases)
    # ------------------------------------------------------------------------------------------

    def _zsp_tools(self):
        return (self.policy.doc.get("zero_standing") or {}).get("tools") or []

    def grant_lease(self, job_id, tools, minutes=15, via="laptop-window"):
        """Just-in-time access: the human grants a job temporary access to listed tools. The lease
        expires on its own; nothing is held permanently. (Approval rules still apply on top.)"""
        cap = float((self.policy.doc.get("zero_standing") or {}).get("max_minutes", 60))
        minutes = min(float(minutes), cap)
        lid = "L-" + secrets.token_hex(6)
        with self._cv:
            self.state.data["leases"][lid] = {"job": job_id, "tools": list(tools), "via": via,
                                              "expires": time.time() + minutes * 60, "revoked": False}
            self.state.save()
        self._log({"event": "lease", "via": via, "lease": lid, "job": job_id, "tools": list(tools),
                   "minutes": minutes, "result": "granted"})
        return {"ok": True, "lease": lid, "minutes": minutes}

    def end_lease(self, lease_id, via="voice"):
        with self._cv:
            lease = self.state.data["leases"].get(lease_id)
            if lease:
                lease["revoked"] = True
                self.state.save()
        if lease:
            self._log({"event": "lease", "via": via, "lease": lease_id, "result": "ended"})
        return {"ok": bool(lease)}

    def _active_lease(self, job_id, tool_name):
        now = time.time()
        for lid, l in self.state.data["leases"].items():
            if l["job"] == job_id and not l.get("revoked") and l["expires"] > now \
                    and self.matches(tool_name, l["tools"]):
                return lid
        return None

    def _zsp_check(self, job_id, tool_name):
        if not self.matches(tool_name, self._zsp_tools()):
            return None
        if self._active_lease(job_id, tool_name):
            return None
        return "no standing access", (f"TARA: '{tool_name}' has no standing access; it needs a "
                                      "time-limited task lease from the human")

    def checkout_credential(self, lease_id, name, tool_name):
        """Release a credential to the executor (never the agent) only inside a live lease that
        covers the tool the credential is scoped to. In-process only: no HTTP route exposes this."""
        creds = self.policy.doc.get("credentials") or {}
        c = creds.get(name)
        lease = self.state.data["leases"].get(lease_id)
        ok = bool(c and lease and not lease.get("revoked") and lease["expires"] > time.time()
                  and self.matches(tool_name, lease["tools"]) and self.matches(tool_name, c.get("tools") or [])
                  and not self._scope_blocked(None, lease["job"], None))
        self._log({"event": "credential", "lease": lease_id, "name": name, "tool": tool_name,
                   "result": "released" if ok else "refused"})
        if not ok:
            return None
        return self._secret(c["file"])

    # ------------------------------------------------------------------------------------------
    # 7. Verifiable execution receipts
    # ------------------------------------------------------------------------------------------

    def _index_authorization(self, session_id, ahash, info):
        idx = self._exec_index[session_id]
        idx[ahash] = {**info, "at": time.time()}
        idx.move_to_end(ahash)
        while len(idx) > MAX_EXEC_INDEX:
            idx.popitem(last=False)

    def record_execution(self, session_id, job_id, tool_name, tool_input, response):
        """After a tool actually ran: sign a receipt of WHAT executed (the exact action hash and a
        hash of its result) and link it to the authorization that permitted it. An execution with
        no matching authorization is flagged and raised as an alert."""
        from core import action_hash, summarize      # local import: core imports this module
        ahash = action_hash(tool_name, tool_input)
        text = response if isinstance(response, str) else _canonical(response)
        auth = self._exec_index.get(session_id, {}).get(ahash)
        body = {"exec_id": "E-" + secrets.token_hex(6), "session": session_id, "job": job_id,
                "tool": tool_name, "action": summarize(tool_name, tool_input), "action_hash": ahash,
                "result_sha256": hashlib.sha256((text or "").encode()).hexdigest(),
                "executed_at": round(time.time(), 3),
                "authorized_by": auth.get("decision") if auth else None,
                "request_id": auth.get("request_id", "") if auth else "",
                "grant": auth.get("grant", "") if auth else ""}
        body["unauthorized"] = auth is None
        rec = {**body, "ed25519": self.signer.sign(_canonical(body)), "pubkey": self.signer.public_hex()}
        with open(self.executions_path, "a", encoding="utf-8") as f:
            f.write(_canonical(rec) + "\n")
        self._log({"event": "execute", "exec_id": body["exec_id"], "session": session_id, "tool": tool_name,
                   "action": body["action"], "action_hash": ahash, "result_sha256": body["result_sha256"],
                   "authorized_by": body["authorized_by"], "request_id": body["request_id"],
                   "result": "UNAUTHORIZED execution" if auth is None else "executed as authorized"})
        if auth is None:
            self.on_alert(f"TARA: an action ran with no matching authorization: {body['action']}")
            if (self.policy.doc.get("containment") or {}).get("unauthorized_execution") == "contain":
                self.contain("session", session_id, "an action executed without authorization",
                             via="execution-receipt")
        return rec

    def verify_execution(self, exec_id):
        """Check an execution receipt with only the public key."""
        from core import verify_sig
        if not os.path.exists(self.executions_path):
            return {"ok": False, "reason": "no execution receipts"}
        with open(self.executions_path, encoding="utf-8") as f:
            for line in f:
                rec = json.loads(line)
                if rec.get("exec_id") == exec_id:
                    body = {k: v for k, v in rec.items() if k not in ("ed25519", "pubkey")}
                    ok = verify_sig(rec.get("pubkey", ""), _canonical(body), rec.get("ed25519", ""))
                    return {"ok": ok, **body}
        return {"ok": False, "reason": "unknown execution receipt"}

    # ------------------------------------------------------------------------------------------
    # 8. Independent approval device
    # ------------------------------------------------------------------------------------------

    def _devices_path(self):
        return os.path.join(self.secrets_dir, "devices.json")

    def _devices(self):
        try:
            with open(self._devices_path(), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def enroll_device(self, device_id, pub_hex, name="", via="laptop-window"):
        """Register an approval device's Ed25519 public key. Only the human at the laptop window
        can enroll one; its private key lives on the device and never reaches the agent."""
        if via not in HUMAN_CHANNELS:
            return {"ok": False, "reason": "devices are enrolled only from the TARA window on the laptop"}
        try:
            bytes.fromhex(pub_hex)
            if len(pub_hex) != 64:
                raise ValueError
        except (TypeError, ValueError):
            return {"ok": False, "reason": "public key must be 32 bytes of hex"}
        devs = self._devices()
        devs[str(device_id)] = {"pub": pub_hex, "name": name, "at": time.time()}
        os.makedirs(self.secrets_dir, exist_ok=True)
        with open(self._devices_path(), "w", encoding="utf-8") as f:
            json.dump(devs, f)
        self._log({"event": "device_enroll", "via": via, "device": str(device_id), "pubkey": pub_hex,
                   "result": "enrolled"})
        return {"ok": True}

    @staticmethod
    def challenge_text(ch):
        return _canonical(ch)

    def device_challenge(self, request_id):
        """What an approval device shows and signs: the exact action (summary + hash) and a
        per-request nonce, so a signature approves this one action and nothing else."""
        with self._cv:
            self._expire_locked()
            r = self._requests.get(request_id)
            if not r or r.status != "pending":
                return {"ok": False, "reason": "no such pending request"}
            return {"ok": True, "challenge": {"request_id": r.request_id, "action_hash": r.action_hash,
                                              "summary": r.summary, "nonce": r.nonce,
                                              "expires": round(r.expires, 3)}}

    def approve_device(self, device_id, request_id, signature, via="device"):
        from core import MAX_CODE_ATTEMPTS, verify_sig
        dev = self._devices().get(str(device_id))
        with self._cv:
            self._expire_locked()
            r = self._requests.get(request_id)
            if not r or r.status != "pending":
                return {"ok": False, "reason": "no such pending request"}
            ch = {"request_id": r.request_id, "action_hash": r.action_hash, "summary": r.summary,
                  "nonce": r.nonce, "expires": round(r.expires, 3)}
            if not dev or not verify_sig(dev["pub"], self.challenge_text(ch), str(signature)):
                r.attempts += 1
                if r.attempts >= MAX_CODE_ATTEMPTS:
                    r.status = "denied"
                self._log({"event": "device_rejected", "via": via, "device": str(device_id),
                           "request_id": request_id, "result": "bad or unknown device signature"})
                self._cv.notify_all()
                return {"ok": False, "reason": "device signature not valid for this request"}
            who = "dev:" + str(device_id)
            if r.level == "two_person":
                r.approved_by = tuple(sorted(set(r.approved_by) | {who}))
                if len(r.approved_by) < 2:
                    self._log({"event": "approve_partial", "via": via, "request_id": r.request_id,
                               "action": r.summary, "approver": who, "result": "one of two approvals"})
                    return {"ok": False, "partial": True, "request_id": r.request_id,
                            "reason": "first device approval recorded; a second, different approver is needed"}
            return self._approved(r, f"{via}:{device_id}")

    # ------------------------------------------------------------------------------------------
    # 10. Policy simulation and shadow mode
    # ------------------------------------------------------------------------------------------

    def simulate_policy(self, candidate_path, actions, cwd=None):
        """Evaluate a candidate policy against a list of actions WITHOUT enforcing it or touching
        any state. Returns each action's live vs candidate decision and a summary of the changes."""
        from core import Policy
        cand = Policy(candidate_path)
        rows, summary = [], collections.Counter()
        for a in actions:
            tool, inp = a["tool_name"], a.get("tool_input") or {}
            live = self.policy.evaluate(tool, inp, a.get("cwd", cwd))
            new = cand.evaluate(tool, inp, a.get("cwd", cwd))
            changed = live[0] != new[0]
            rows.append({"tool_name": tool, "live": live[0], "live_rule": live[1],
                         "candidate": new[0], "candidate_rule": new[1], "changed": changed})
            summary["actions"] += 1
            if changed:
                summary["changed"] += 1
                summary[f"{live[0]}->{new[0]}"] += 1
        self._log({"event": "simulate", "candidate": os.path.basename(candidate_path),
                   "summary": dict(summary), "result": "simulated (not enforced)"})
        return {"rows": rows, "summary": dict(summary)}

    def _shadow(self, tool_name, tool_input, cwd):
        """Shadow mode: the candidate policy is evaluated next to the live one and differences are
        written to the audit log. Never enforced."""
        if not getattr(self, "shadow_policy", None):
            return None
        try:
            d, rule, _ = self.shadow_policy.evaluate(tool_name, tool_input, cwd)
            return {"decision": d, "rule": rule}
        except Exception as e:                      # a broken candidate must never affect enforcement
            return {"decision": "error", "rule": type(e).__name__}
