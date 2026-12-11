#!/usr/bin/env python3
"""Standalone zero-dependency verifier for 050-aes-cipher-invcipher-boolean-circuits.
Verifies all 48 flat AES-128/192/256 Cipher and InvCipher circuits against FIPS 197 Appendix B & C KATs
plus random independent round-key vectors (128 vectors/circuit), exact gate/depth/dead-gate counts,
and last-gate mutation must-fail control.
"""
import os, json, random

def xtime(a): return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1) & 0xff
def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        a = xtime(a); b >>= 1
    return p
def ginv(a):
    if a == 0: return 0
    r, base, e = 1, a, 254
    while e:
        if e & 1: r = gmul(r, base)
        base = gmul(base, base); e >>= 1
    return r
def rot8(x, s): return ((x << s) | (x >> (8 - s))) & 0xff
SBOX = [ginv(x) ^ rot8(ginv(x),1) ^ rot8(ginv(x),2) ^ rot8(ginv(x),3) ^ rot8(ginv(x),4) ^ 0x63 for x in range(256)]
ISBOX = [0]*256
for i, v in enumerate(SBOX): ISBOX[v] = i
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

def aes_key_expansion(key_bytes):
    nk = len(key_bytes) // 4
    nr = {4: 10, 6: 12, 8: 14}[nk]
    w = [list(key_bytes[4*i:4*i+4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        tmp = list(w[i - 1])
        if i % nk == 0:
            tmp = [SBOX[tmp[1]] ^ RCON[i // nk - 1], SBOX[tmp[2]], SBOX[tmp[3]], SBOX[tmp[0]]]
        elif nk > 6 and i % nk == 4:
            tmp = [SBOX[b] for b in tmp]
        w.append([w[i - nk][k] ^ tmp[k] for k in range(4)])
    return [bytes(b for c in range(4) for b in w[4*r + c]) for r in range(nr + 1)]

def aes_cipher(ptx, rks):
    nr = len(rks) - 1
    s = [ptx[i] ^ rks[0][i] for i in range(16)]
    for r in range(1, nr + 1):
        s = [SBOX[b] for b in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        if r < nr:
            ns = [0]*16
            for c in range(4):
                a0, a1, a2, a3 = s[4*c:4*c+4]
                ns[4*c+0] = gmul(a0,2)^gmul(a1,3)^a2^a3
                ns[4*c+1] = a0^gmul(a1,2)^gmul(a2,3)^a3
                ns[4*c+2] = a0^a1^gmul(a2,2)^gmul(a3,3)
                ns[4*c+3] = gmul(a0,3)^a1^a2^gmul(a3,2)
            s = ns
        s = [s[i] ^ rks[r][i] for i in range(16)]
    return bytes(s)

def aes_invcipher(ctx, rks):
    nr = len(rks) - 1
    s = [ctx[i] ^ rks[nr][i] for i in range(16)]
    for r in range(nr - 1, -1, -1):
        s = [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]
        s = [ISBOX[b] for b in s]
        s = [s[i] ^ rks[r][i] for i in range(16)]
        if r > 0:
            ns = [0]*16
            for c in range(4):
                a0, a1, a2, a3 = s[4*c:4*c+4]
                ns[4*c+0] = gmul(a0,14)^gmul(a1,11)^gmul(a2,13)^gmul(a3,9)
                ns[4*c+1] = gmul(a0,9)^gmul(a1,14)^gmul(a2,11)^gmul(a3,13)
                ns[4*c+2] = gmul(a0,13)^gmul(a1,9)^gmul(a2,14)^gmul(a3,11)
                ns[4*c+3] = gmul(a0,11)^gmul(a1,13)^gmul(a2,9)^gmul(a3,14)
            s = ns
    return bytes(s)

def eval_slp(path, direction, nr, n_vecs=128, mutate_last=False):
    inps, outs, gates = [], [], []
    with open(path) as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith('#'): continue
            if s.startswith('Inputs:'): inps = s.split()[1:]
            elif s.startswith('Outputs:'): outs = s.split()[1:]
            else:
                op, dst, a, b = s.split()
                gates.append((op, dst, a, b))
    if mutate_last:
        op, dst, a, b = gates[-1]
        gates[-1] = ('XNOR' if op == 'XOR' else 'XOR', dst, a, b)

    rng = random.Random(20261211 + nr + (0 if direction == 'cipher' else 100))
    kats = []
    if nr == 10:
        kats.append((bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c'), bytes.fromhex('3243f6a8885a308d313198a2e0370734')))
        kats.append((bytes.fromhex('000102030405060708090a0b0c0d0e0f'), bytes.fromhex('00112233445566778899aabbccddeeff')))
    elif nr == 12:
        kats.append((bytes.fromhex('000102030405060708090a0b0c0d0e0f1011121314151617'), bytes.fromhex('00112233445566778899aabbccddeeff')))
    else:
        kats.append((bytes.fromhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'), bytes.fromhex('00112233445566778899aabbccddeeff')))

    vecs_in, vecs_rks, vecs_exp = [], [], []
    for kb, pb in kats:
        rks = aes_key_expansion(kb)
        cb = aes_cipher(pb, rks)
        if direction == 'cipher':
            vecs_in.append(pb); vecs_rks.append(rks); vecs_exp.append(cb)
        else:
            vecs_in.append(cb); vecs_rks.append(rks); vecs_exp.append(pb)
    while len(vecs_in) < n_vecs:
        rks = [bytes(rng.getrandbits(8) for _ in range(16)) for _ in range(nr + 1)]
        blk = bytes(rng.getrandbits(8) for _ in range(16))
        if direction == 'cipher':
            vecs_in.append(blk); vecs_rks.append(rks); vecs_exp.append(aes_cipher(blk, rks))
        else:
            vecs_in.append(blk); vecs_rks.append(rks); vecs_exp.append(aes_invcipher(blk, rks))

    M = (1 << n_vecs) - 1
    vals = {nm: 0 for nm in inps}
    for vi in range(n_vecs):
        bv = 1 << vi
        blk = vecs_in[vi]
        for b in range(16):
            for k in range(8):
                if (blk[b] >> (7 - k)) & 1: vals[f'x{8*b + k}'] |= bv
        for r in range(nr + 1):
            rk = vecs_rks[vi][r]
            off = 128 * (r + 1)
            for b in range(16):
                for k in range(8):
                    if (rk[b] >> (7 - k)) & 1: vals[f'x{off + 8*b + k}'] |= bv

    gd = {nm: 0 for nm in inps}
    ad = {nm: 0 for nm in inps}
    cnt = {'AND': 0, 'XOR': 0, 'XNOR': 0}
    for op, dst, a, b in gates:
        assert op in cnt, f'Disallowed gate {op}'
        cnt[op] += 1
        va, vb = vals[a], vals[b]
        if op == 'AND': vals[dst] = va & vb; ad[dst] = max(ad[a], ad[b]) + 1
        elif op == 'XOR': vals[dst] = va ^ vb; ad[dst] = max(ad[a], ad[b])
        else: vals[dst] = (va ^ vb) ^ M; ad[dst] = max(ad[a], ad[b])
        gd[dst] = max(gd[a], gd[b]) + 1

    ok = True
    for vi in range(n_vecs):
        exp = vecs_exp[vi]
        for b in range(16):
            got_b = 0
            for k in range(8):
                if (vals[outs[8*b + k]] >> vi) & 1: got_b |= (1 << (7 - k))
            if got_b != exp[b]:
                ok = False; break
        if not ok: break

    live = set(outs)
    for op, dst, a, b in reversed(gates):
        if dst in live: live.add(a); live.add(b)
    dead = sum(1 for _, dst, _, _ in gates if dst not in live)
    return ok, {
        'total_gates': len(gates), 'and': cnt['AND'], 'xor': cnt['XOR'], 'xnor': cnt['XNOR'], 'not': 0,
        'gate_depth': max(gd[o] for o in outs), 'and_depth': max(ad[o] for o in outs), 'dead_gates': dead
    }

def main():
    root = os.path.dirname(os.path.abspath(__file__))
    idx = json.load(open(os.path.join(root, 'circuits', 'index.json')))
    for e in idx:
        p = os.path.join(root, e['file'])
        ok, st = eval_slp(p, e['direction'], e['nr'], n_vecs=128, mutate_last=False)
        assert ok, f"FAIL {e['name']}"
        for k in ('total_gates', 'and', 'xor', 'xnor', 'not', 'gate_depth', 'and_depth', 'dead_gates'):
            assert st[k] == e[k], f"Mismatch {e['name']} {k}: {st[k]} != {e[k]}"
        ok_m, _ = eval_slp(p, e['direction'], e['nr'], n_vecs=16, mutate_last=True)
        assert not ok_m, f"Mutation control failed on {e['name']}"
        print(f"[PASS] {e['name']:30s} A={st['and']:5d} AD={st['and_depth']:2d} G={st['total_gates']:5d} GD={st['gate_depth']:3d} 128v+KAT+mut OK")
    print(f"ALL {len(idx)} AES CIPHER & INVCIPHER CIRCUITS VERIFIED.")

if __name__ == '__main__':
    main()
