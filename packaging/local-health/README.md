# Optional local service measurements

Linux only. No installer or automatic enablement. Existing monitoring and SSH checks stay in place. A local administrator approves the units and counters on each host. The remote API cannot select files or execute commands. Keep the agent unprivileged with ProtectHome=yes.

For a separate authorized rollout, use a root-owned, non-writable-by-others directory /usr/local/lib/askio-health with collect.py, the supplied systemd service and timer, and root-owned mode 0600 /etc/askio-health/config.json. The service assumes the askio-agent group, Python 3, systemd and procfs. Test on a staging host before enabling the timer. Remove or stop the timer to stop sampling. A stale snapshot cannot satisfy a new check.

Example local config:

```json
{
  "selector": {
    "file": "/etc/example/runtime.json",
    "engine": {"key":"engine","labels":{"blue":"blue","green":"green"}},
    "release": {"key":"revision","present":"current","absent":"legacy"}
  },
  "services": {
    "example": {"fields":["ports","fd","soft","threads","anon","goLimit","journalError"]},
    "example-sender": {"fields":["held"],"heldRoot":"/var/lib/example/held","levels":2,"filename":"result.json"}
  }
}
```

Unit names omit .service. Use fields [] for active/MainPID alone. Labels are locally mapped, never raw selector values. Presence means a nonblank string, while a missing revision in readable JSON maps to the absent label. Unreadable JSON yields no labels. The held counter traverses exactly the configured number of directories and counts only matching regular files without reading them. Missing roots and traversal failures remain unknown. Listener ownership uses MainPID socket inodes in its network namespace. The journal check requests priority metadata only, err or worse in the previous three minutes. The helper extracts only numeric GOMEMLIMIT bytes from the local process and never exports environment entries, journal messages or file contents. Unsupported formats or denied counters are absent.

One root-owned 32 KiB maximum snapshot replaces the previous snapshot atomically under /run/askio-health. The timer jitters collection across hosts. A normal 30s authenticated heartbeat carries the latest local_health v1 batch, repeating it on subsequent heartbeats until replaced. The server deduplicates by capture time. Use synchronized clocks. Host and process CPU deltas share consecutive heartbeat samples after one warm-up tick. cpu_percent still includes steal, cpu_steal_percent reports that portion separately.

Run python3 -B -m unittest discover -s packaging/local-health. Linux Go tests cover the CPU baseline and next window. No release or fleet installation is part of this change.
