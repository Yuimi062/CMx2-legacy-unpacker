"""Combat Mission legacy unpacker: spawn the original exe, freeze at OEP,
rebuild a standalone runnable image.

Pipeline:
  1. spawn the original exe (no debugger attached)
  2. poll image header until NumberOfSections >= 5 (unpack finished)
  3. write EB FE at OEP (spin trap), wait for a thread to land there
  4. NtSuspendProcess, dump full image + .data (virgin state)
  5. optionally watch encoded regions (top-byte-FF dword runs) and
     merge their decoded bytes if a long enough window exists
  6. rebuild PE: fix section names/characteristics, static .idata
     (from the resolved IAT + module export maps), trim the loader tail,
     clear ASLR, write unpacked exe

Usage:
  python gs_unpack.py --exe "CM Black Sea.exe" --out cmbs_unpacked2.exe
  python gs_unpack.py --exe target.exe --crt-fix crt_decoded.bin
"""
import argparse, ctypes, json, os, struct, sys, time
from ctypes import wintypes

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.restype = ctypes.c_void_p
k32.CreateProcessW.restype = wintypes.BOOL
k32.VirtualQueryEx.restype = ctypes.c_size_t

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_WRITE = 0x0020
TH32CS_SNAPTHREAD = 0x00000004
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ('cb', wintypes.DWORD), ('lpReserved', wintypes.LPWSTR),
        ('lpDesktop', wintypes.LPWSTR), ('lpTitle', wintypes.LPWSTR),
        ('dwX', wintypes.DWORD), ('dwY', wintypes.DWORD),
        ('dwXSize', wintypes.DWORD), ('dwYSize', wintypes.DWORD),
        ('dwXCountChars', wintypes.DWORD), ('dwYCountChars', wintypes.DWORD),
        ('dwFillAttribute', wintypes.DWORD), ('dwFlags', wintypes.DWORD),
        ('wShowWindow', wintypes.WORD), ('cbReserved2', wintypes.WORD),
        ('lpReserved2', ctypes.c_void_p), ('hStdInput', wintypes.HANDLE),
        ('hStdOutput', wintypes.HANDLE), ('hStdError', wintypes.HANDLE)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [('hProcess', wintypes.HANDLE), ('hThread', wintypes.HANDLE),
                ('dwProcessId', wintypes.DWORD), ('dwThreadId', wintypes.DWORD)]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                ('th32ThreadID', wintypes.DWORD),
                ('th32OwnerProcessID', wintypes.DWORD),
                ('tpBasePri', wintypes.LONG), ('tpDeltaPri', wintypes.LONG),
                ('dwFlags', wintypes.DWORD)]


class MODULEENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('th32ModuleID', wintypes.DWORD),
                ('th32ProcessID', wintypes.DWORD),
                ('GlblcntUsage', wintypes.DWORD),
                ('ProccntUsage', wintypes.DWORD),
                ('modBaseAddr', ctypes.c_void_p),
                ('modBaseSize', wintypes.DWORD), ('hModule', wintypes.HANDLE),
                ('szModule', wintypes.CHAR * 256),
                ('szExePath', wintypes.CHAR * 260)]


class CONTEXT32(ctypes.Structure):
    _fields_ = [
        ('ContextFlags', wintypes.DWORD),
        ('Dr0', wintypes.DWORD), ('Dr1', wintypes.DWORD),
        ('Dr2', wintypes.DWORD), ('Dr3', wintypes.DWORD),
        ('Dr6', wintypes.DWORD), ('Dr7', wintypes.DWORD),
        ('FloatSave', ctypes.c_byte * 112),
        ('SegGs', wintypes.DWORD), ('SegFs', wintypes.DWORD),
        ('SegEs', wintypes.DWORD), ('SegDs', wintypes.DWORD),
        ('Edi', wintypes.DWORD), ('Esi', wintypes.DWORD),
        ('Ebx', wintypes.DWORD), ('Edx', wintypes.DWORD),
        ('Ecx', wintypes.DWORD), ('Eax', wintypes.DWORD),
        ('Ebp', wintypes.DWORD), ('Eip', wintypes.DWORD),
        ('SegCs', wintypes.DWORD), ('EFlags', wintypes.DWORD),
        ('Esp', wintypes.DWORD), ('SegSs', wintypes.DWORD),
        ('ExtendedRegisters', ctypes.c_byte * 512)]


ntdll = ctypes.WinDLL('ntdll')
NtSuspendProcess = ntdll.NtSuspendProcess
NtSuspendProcess.argtypes = [ctypes.c_void_p]
NtResumeProcess = ntdll.NtResumeProcess
NtResumeProcess.argtypes = [ctypes.c_void_p]
Wow64GetThreadContext = k32.Wow64GetThreadContext

BASE = 0x400000


def rpm(h, addr, size):
    buf = (ctypes.c_byte * size)()
    n = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size,
                                 ctypes.byref(n)):
        return None
    return bytes(bytearray(buf)[:n.value])


def wpm(h, addr, data):
    n = ctypes.c_size_t(0)
    old = wintypes.DWORD(0)
    k32.VirtualProtectEx(h, ctypes.c_void_p(addr),
                         ctypes.c_size_t(len(data)), 0x40,
                         ctypes.byref(old))
    ok = k32.WriteProcessMemory(h, ctypes.c_void_p(addr), data,
                                len(data), ctypes.byref(n))
    k32.VirtualProtectEx(h, ctypes.c_void_p(addr),
                         ctypes.c_size_t(len(data)), old.value,
                         ctypes.byref(old))
    return ok


def parse_pe(hdr):
    if not hdr or hdr[:2] != b'MZ' or len(hdr) < 0x200:
        return None
    e = struct.unpack_from('<I', hdr, 0x3C)[0]
    if e + 0x58 > len(hdr) or hdr[e:e + 4] != b'PE\x00\x00':
        return None
    nsect = struct.unpack_from('<H', hdr, e + 6)[0]
    soh = struct.unpack_from('<H', hdr, e + 20)[0]
    opt = e + 24
    ep = struct.unpack_from('<I', hdr, opt + 16)[0]
    soi = struct.unpack_from('<I', hdr, opt + 56)[0]
    sects = []
    soff = opt + soh
    for i in range(min(nsect, 16)):
        if soff + (i + 1) * 40 > len(hdr):
            break
        s = hdr[soff + i * 40:soff + (i + 1) * 40]
        name = s[:8].split(b'\x00')[0].decode('latin1', 'replace')
        vsz, va, rsz, raw = struct.unpack_from('<IIII', s, 8)
        sects.append(dict(name=name, va=va, vsz=vsz, raw=raw, rsz=rsz))
    return dict(nsect=nsect, ep=ep, soi=soi, sects=sects)


def looks_like_code(b):
    if not b or len(b) < 8:
        return False
    return b[0] in (0x55, 0x6A, 0x68, 0xE8, 0xE9, 0x83, 0x8B) and \
        b != b'\x00' * len(b)


def dump_range(h, va, size):
    parts = []
    off = 0
    while off < size:
        chunk = min(0x10000, size - off)
        b = rpm(h, va + off, chunk)
        if b is None:
            b = b'\x00' * chunk
        elif len(b) < chunk:
            b = b + b'\x00' * (chunk - len(b))
        parts.append(b)
        off += chunk
    return b''.join(parts)


def spawn(exe, cwd):
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    ok = k32.CreateProcessW(exe, None, None, None, False, 0, None, cwd,
                            ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        raise OSError('CreateProcess failed %d' % ctypes.get_last_error())
    return pi.dwProcessId, pi.hProcess, pi.dwThreadId, pi.hThread


def thread_eips(pid):
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []
    out = []
    te = THREADENTRY32()
    te.dwSize = ctypes.sizeof(THREADENTRY32)
    if k32.Thread32First(snap, ctypes.byref(te)):
        while True:
            if te.th32OwnerProcessID == pid:
                th = k32.OpenThread(0x0048, False, te.th32ThreadID)
                if th:
                    k32.SuspendThread(th)
                    c = CONTEXT32()
                    c.ContextFlags = 0x00010003
                    if Wow64GetThreadContext(th, ctypes.byref(c)):
                        out.append((te.th32ThreadID, c.Eip, th))
                    else:
                        k32.ResumeThread(th)
                        k32.CloseHandle(th)
            if not k32.Thread32Next(snap, ctypes.byref(te)):
                break
    k32.CloseHandle(snap)
    return out


def list_modules(h, pid):
    """Enumerate loaded DLLs and parse their export tables from the
    target's memory (ASLR-safe: uses this run's actual base)."""
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE |
                                        TH32CS_SNAPMODULE32, pid)
    mods = []
    me = MODULEENTRY32()
    me.dwSize = ctypes.sizeof(MODULEENTRY32)
    if k32.Module32First(snap, ctypes.byref(me)):
        while True:
            base = me.modBaseAddr or 0
            mods.append(dict(name=me.szModule.decode('latin1', 'replace'),
                             path=me.szExePath.decode('latin1', 'replace'),
                             base=base, size=me.modBaseSize))
            if not k32.Module32Next(snap, ctypes.byref(me)):
                break
    k32.CloseHandle(snap)
    # parse export dir of each module in target memory
    for m in mods:
        m['emap'] = {}
        hdr = rpm(h, m['base'], 0x400)
        if not hdr or hdr[:2] != b'MZ':
            continue
        e = struct.unpack_from('<I', hdr, 0x3C)[0]
        if hdr[e:e + 4] != b'PE\x00\x00':
            continue
        opt = e + 24
        ed_rva, ed_sz = struct.unpack_from('<II', hdr, opt + 96)
        if not ed_rva:
            continue
        ed = rpm(h, m['base'] + ed_rva, 0x28)
        if not ed:
            continue
        (ch, ts, vmaj, vmin, name_rva, base_o, nfn, nname,
         ft, fn, on) = struct.unpack_from('<IIHHIIIIIII', ed)
        if not (0 < nfn < 0x100000 and 0 <= nname < 0x100000 and
                0 < ft < 0x7FFFFFFF):
            continue
        ordn = rpm(h, m['base'] + on, nname * 2) or b''
        names = rpm(h, m['base'] + fn, nname * 4) or b''
        funcs = rpm(h, m['base'] + ft, nfn * 4) or b''
        for i in range(nname):
            if i * 4 + 4 > len(names):
                break
            nr = struct.unpack_from('<I', names, i * 4)[0]
            ov = struct.unpack_from('<H', ordn, i * 2)[0] if \
                i * 2 + 2 <= len(ordn) else 0
            if ov * 4 + 4 > len(funcs):
                continue
            fa = m['base'] + struct.unpack_from('<I', funcs, ov * 4)[0]
            s = rpm(h, m['base'] + nr, 64) or b''
            nm = s.split(b'\x00')[0].decode('latin1', 'replace')
            if nm:
                m['emap'][fa] = nm
        # ordinal-only exports: base_o..base_o+nfn have no name; mark
        for ov in range(nfn):
            if ov * 4 + 4 > len(funcs):
                break
            fa = m['base'] + struct.unpack_from('<I', funcs, ov * 4)[0]
            m['emap'].setdefault(fa, '#%d' % (base_o + ov))
    return mods


def find_mod(mods, addr):
    for m in mods:
        if m['base'] <= addr < m['base'] + m['size']:
            return m
    return None


# ---------- rebuild ----------
SEC_NAMES = [b'.text\x00\x00\x00', b'.rdata\x00\x00',
             b'.data\x00\x00\x00', b'.rsrc\x00\x00\x00',
             b'.idata\x00\x00']
SEC_CHARS = [0x60000020, 0xC0000040, 0xC0000040, 0x40000040, 0xC0000040]


def rebuild(image, pe, mods, out_path, no_idata=False):
    """image is image-layout: byte offset == RVA. We emit a flat PE
    where PointerToRawData == VirtualAddress (file mirrors image).

    Import strategy: the unpacked image still carries the ORIGINAL
    import descriptors inside its rdata (the loader resolves thunks in place
    and leaves the descriptor/name tables intact). Clone them into a
    new .idata; synthesize an ILT per descriptor when OriginalFirstThunk
    is zero (thunk values are already resolved pointers, or ordinals
    via #N from the export map).
    Fallback: if the import dir is missing/broken, scan for the
    pointer-dense IAT run and synthesize everything."""
    data = bytearray(image)
    peoff = struct.unpack_from('<I', data, 0x3C)[0]
    opt = peoff + 24
    soh = struct.unpack_from('<H', data, peoff + 20)[0]
    nsec = pe['nsect']
    sec_table = opt + soh

    def rva2off(rva):
        return rva if 0 <= rva < len(data) else None

    # ---- read existing import descriptors, if any ----
    imp_rva, imp_sz = struct.unpack_from('<II', data, opt + 0x60 + 8)
    if no_idata:
        # Flatten headers only; the in-image import dir/ILT/IAT are
        # already consistent, the loader uses them directly.
        print('  keeping in-image import directory at rva',
              hex(imp_rva))
        for i in range(nsec):
            o = sec_table + i * 0x28
            s = pe['sects'][i]
            data[o:o + 8] = SEC_NAMES[i] if i < len(SEC_NAMES) else \
                b'.sec%d\x00\x00\x00' % i
            struct.pack_into('<II', data, o + 0x10,
                             (s['vsz'] + 0x1FF) & ~0x1FF, s['va'])
            struct.pack_into('<I', data, o + 0x24,
                             SEC_CHARS[i] if i < len(SEC_CHARS)
                             else 0xC0000040)
        dch = struct.unpack_from('<H', data, opt + 0x46)[0]
        struct.pack_into('<H', data, opt + 0x46, dch & ~0x40)
        for idx in (6, 9, 11):
            struct.pack_into('<II', data, opt + 0x60 + idx * 8, 0, 0)
        open(out_path, 'wb').write(bytes(data))
        print('  wrote', out_path, len(data))
        return
    groups = []     # (dll_name, [(thunk_rva, resolved_value), ...])
    iat_lo = iat_hi = 0
    if 0 < imp_rva < len(data) - 20 and imp_sz > 0:
        o = imp_rva
        while o + 20 <= len(data):
            oft, ts, fc, nrva, ft = struct.unpack_from('<IIIII',
                                                       data, o)
            if ft == 0 and nrva == 0:
                break
            o += 20
            if not (0 < ft < len(data)):
                continue
            # dll name
            name = ''
            if 0 < nrva < len(data):
                name = data[nrva:nrva + 128].split(b'\x00')[0].decode(
                    'latin1', 'replace')
            slots = []
            base = oft if oft else ft
            if not (0 < base < len(data)):
                continue
            q = base
            while q + 4 <= len(data):
                v = struct.unpack_from('<I', data, q)[0]
                if v == 0:
                    break
                slots.append((q, v))
                q += 4
            if slots:
                groups.append((name, slots))
                iat_lo = min(iat_lo or slots[0][0], slots[0][0])
                iat_hi = max(iat_hi, slots[-1][0] + 4)
        print('  cloned import descriptors:', len(groups),
              'slots', sum(len(g[1]) for g in groups))

    # ---- fallback: scan for dense IAT run ----
    if not groups:
        data_range = (0, 0)
        for i, s in enumerate(pe['sects']):
            if s['name'].lower() == '.data' or (i == 2 and not any(
                    x['name'].lower() == '.data' for x in pe['sects'])):
                data_range = (s['va'], s['va'] + s['vsz'])
                break
        dl, dh = data_range
        best = []
        for s in pe['sects']:
            va = s['va']
            if dl <= va < dh:
                continue
            run = []
            end = min(va + s['vsz'], len(data))
            for rva in range(va, end, 4):
                v = struct.unpack_from('<I', data, rva)[0]
                if find_mod(mods, v):
                    run.append((rva, v))
                else:
                    if len(run) >= 4:
                        best.append(run)
                    run = []
            if len(run) >= 4:
                best.append(run)
        if best:
            run = max(best, key=len)
            # split by dll
            i = 0
            while i < len(run):
                m = find_mod(mods, run[i][1])
                dll = m['name'] if m else 'unknown'
                grp = [run[i]]
                i += 1
                while i < len(run) and find_mod(mods, run[i][1]) and \
                        find_mod(mods, run[i][1])['name'] == dll and \
                        run[i][0] == grp[-1][0] + 4:
                    grp.append(run[i]); i += 1
                groups.append((dll, grp))
            iat_lo, iat_hi = run[0][0], run[-1][0] + 4
        print('  scan fallback groups:', len(groups))

    # build .idata section
    SEC_RVA = pe['soi']
    SECT_ALIGN, FILE_ALIGN = 0x1000, 0x200
    blob = bytearray()
    ndesc = len(groups)
    blob += b'\x00' * (0x14 * (ndesc + 1))
    ilt_rva = {}
    dll_name_rva = {}
    ibn_rva = {}
    for bi, (dll, slots) in enumerate(groups):
        ilt_rva[bi] = SEC_RVA + len(blob)
        for rva, v in slots:
            m = find_mod(mods, v)
            nm = m['emap'].get(v, '#0') if m else '#0'
            if nm.startswith('#'):
                try:
                    blob += struct.pack('<I',
                                        0x80000000 | int(nm[1:]))
                except ValueError:
                    ibn_rva.setdefault(nm, None)
                    blob += b'\x00\x00\x00\x00'
            else:
                ibn_rva.setdefault(nm, None)
                blob += b'\x00\x00\x00\x00'
        blob += b'\x00\x00\x00\x00'
    for dll, _ in groups:
        if dll not in dll_name_rva:
            dll_name_rva[dll] = SEC_RVA + len(blob)
            blob += dll.encode() + b'\x00'
    for bi, (dll, slots) in enumerate(groups):
        base_ = ilt_rva[bi] - SEC_RVA
        for k, (rva, v) in enumerate(slots):
            m = find_mod(mods, v)
            nm = m['emap'].get(v, '#0') if m else '#0'
            if nm.startswith('#') and nm[1:].isdigit():
                continue
            if ibn_rva[nm] is None:
                ibn_rva[nm] = SEC_RVA + len(blob)
                blob += b'\x00\x00' + nm.encode() + b'\x00'
            struct.pack_into('<I', blob, base_ + k * 4, ibn_rva[nm])
    for bi, (dll, slots) in enumerate(groups):
        struct.pack_into('<IIIII', blob, bi * 0x14,
                         ilt_rva[bi], 0, 0, dll_name_rva[dll],
                         slots[0][0])

    sec_raw = (len(blob) + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1)
    blob += b'\x00' * (sec_raw - len(blob))
    sec_vsize = (len(blob) + SECT_ALIGN - 1) & ~(SECT_ALIGN - 1)
    SEC_OFF = (len(data) + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1)
    data += b'\x00' * (SEC_OFF - len(data)) + bytes(blob)

    # flat layout: PointerToRawData = VirtualAddress, RawSize = VSz
    # rounded up to FileAlignment (image buffer already covers it).
    for i in range(nsec):
        o = sec_table + i * 0x28
        s = pe['sects'][i]
        data[o:o + 8] = SEC_NAMES[i] if i < len(SEC_NAMES) else \
            b'.sec%d\x00\x00\x00' % i
        struct.pack_into('<II', data, o + 0x10,
                         (s['vsz'] + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1),
                         s['va'])
        struct.pack_into('<I', data, o + 0x24,
                         SEC_CHARS[i] if i < len(SEC_CHARS) else 0xC0000040)
    o = sec_table + nsec * 0x28
    data[o:o + 8] = b'.idata\x00\x00'
    struct.pack_into('<IIIIIIHHI', data, o + 8,
                     sec_vsize, SEC_RVA, len(blob), SEC_OFF, 0, 0, 0, 0,
                     0xC0000040)
    struct.pack_into('<H', data, peoff + 6, nsec + 1)
    struct.pack_into('<I', data, opt + 0x38, SEC_RVA + sec_vsize)
    struct.pack_into('<II', data, opt + 0x60 + 1 * 8, SEC_RVA,
                     0x14 * (ndesc + 1))
    struct.pack_into('<II', data, opt + 0x60 + 12 * 8, iat_lo,
                     iat_hi - iat_lo)
    # clear ASLR flag (DllCharacteristics bit 0x40 -> 0)
    dch = struct.unpack_from('<H', data, opt + 0x46)[0]
    struct.pack_into('<H', data, opt + 0x46, dch & ~0x40)
    for idx in (6, 9, 11):
        struct.pack_into('<II', data, opt + 0x60 + idx * 8, 0, 0)
    open(out_path, 'wb').write(bytes(data))
    print('  wrote', out_path, len(data), 'desc', ndesc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--exe', required=True)
    ap.add_argument('--out', default=None)
    ap.add_argument('--timeout', type=float, default=120.0)
    ap.add_argument('--phase2', type=int, default=15,
                    help='seconds to watch for lazily-decoded regions')
    ap.add_argument('--crt-fix', default=None,
                    help='binary file whose decoded bytes are written '
                         'into the rebuilt image at --crt-rva')
    ap.add_argument('--crt-rva', default=None, type=lambda s: int(s, 0),
                    help='image RVA where --crt-fix applies (required '
                         'with --crt-fix)')
    ap.add_argument('--no-idata', action='store_true',
                    help='keep the in-image import directory as-is '
                         'instead of building a new .idata section')
    ap.add_argument('--workdir', default=None)
    args = ap.parse_args()

    exe = os.path.abspath(args.exe)
    out = args.out or (os.path.splitext(exe)[0] + '_unpacked.exe')
    pid, h, htid, hthread = spawn(exe, args.workdir or
                                  os.path.dirname(exe))
    print('spawned pid', pid, exe)
    t0 = time.time()
    last = None
    caught = None
    try:
        while time.time() - t0 < args.timeout:
            hdr = rpm(h, BASE, 0x400)
            info = parse_pe(hdr)
            if info:
                oepb = rpm(h, BASE + info['ep'], 16) or b''
                sig = (info['nsect'], hex(info['ep']), hex(info['soi']),
                       oepb[:8].hex())
                if sig != last:
                    print('%.2fs nsect=%d EP=%s SOI=%s oep=%s' % (
                        time.time() - t0, info['nsect'], hex(info['ep']),
                        hex(info['soi']), oepb[:8].hex()))
                    last = sig
                if info['nsect'] >= 5 and looks_like_code(oepb):
                    caught = info
                    break
            time.sleep(0.01)
        else:
            sys.exit('timeout waiting for unpacked PE')

        oep_va = BASE + caught['ep']
        orig2 = rpm(h, oep_va, 2)
        if orig2 is None:
            sys.exit('cannot read OEP')
        if not wpm(h, oep_va, b'\xeb\xfe'):
            sys.exit('cannot patch OEP spin trap')
        print('spin trap armed at', hex(oep_va))

        hit = None
        while time.time() - t0 < args.timeout:
            threads = thread_eips(pid)
            for tid, e, th in threads:
                if e == oep_va:
                    hit = (tid, e)
            if hit:
                NtSuspendProcess(h)
                for tid, e, th in threads:
                    k32.CloseHandle(th)
                break
            for tid, e, th in threads:
                k32.ResumeThread(th)
                k32.CloseHandle(th)
            time.sleep(0.005)
        if not hit:
            print('warning: no thread landed on OEP; dumping anyway')
            NtSuspendProcess(h)
        else:
            print('oep hit on tid', hit[0])
        wpm(h, oep_va, orig2)

        soi = caught['soi']
        image = bytearray(dump_range(h, BASE, soi))
        print('dumped image', hex(len(image)))

        # module export maps for IAT rebuild (ASLR bases of this run)
        mods = list_modules(h, pid)
        print('modules with exports:', sum(1 for m in mods if m['emap']))

        # ---- phase 2: lazily-decoded regions (top-byte-FF dword runs)
        #     outside .data; freeze-sample while the game runs.
        data_secs = [s for s in caught['sects']
                     if s['name'].lower() in ('.data',)]
        dl = min((s['va'] for s in data_secs), default=0x7F1000)
        dh = max((s['va'] + s['vsz'] for s in data_secs), default=0x9C14A8)
        cand = []
        run = None
        for o in range(0x400, len(image) - 4, 4):
            if dl <= o < dh:
                if run:
                    cand.append(run); run = None
                continue
            v = struct.unpack_from('<I', image, o)[0]
            if (v >> 24) == 0xFF:
                if run and run[1] == o:
                    run = (run[0], o + 4)
                else:
                    if run:
                        cand.append(run)
                    run = (o, o + 4)
            else:
                if run:
                    cand.append(run); run = None
        if run:
            cand.append(run)
        cand = [r for r in cand if r[1] - r[0] >= 0x20]
        print('encoded candidates:', len(cand))

        def decoded(b):
            return sum(1 for i in range(0, len(b) - 4, 4)
                       if BASE + 0x1000 <=
                       struct.unpack_from('<I', b, i)[0] < BASE + soi)

        merged_ranges = []
        if args.phase2 > 0 and cand:
            NtResumeProcess(h)
            t1 = time.time()
            while time.time() - t1 < args.phase2 and cand:
                NtSuspendProcess(h)
                try:
                    for r in list(cand):
                        b = rpm(h, BASE + r[0], r[1] - r[0])
                        if b and len(b) == r[1] - r[0] and decoded(b) >= 2:
                            image[r[0]:r[1]] = b
                            merged_ranges.append(r)
                            print('  captured %08X-%08X (t=%.1fs)'
                                  % (r[0], r[1], time.time() - t1))
                            cand.remove(r)
                finally:
                    NtResumeProcess(h)
                time.sleep(0.01)
            NtSuspendProcess(h)
        print('decoded regions captured:', len(merged_ranges),
              'still encoded:', len(cand))

        if args.crt_fix:
            if args.crt_rva is None:
                sys.exit('--crt-fix requires --crt-rva')
            blob = open(args.crt_fix, 'rb').read()
            image[args.crt_rva:args.crt_rva + len(blob)] = blob
            print('applied crt-fix %d bytes at rva %s' %
                  (len(blob), hex(args.crt_rva)))

        rebuild(image, caught, mods, out,
                no_idata=args.no_idata)
    finally:
        k32.TerminateProcess(h, 0)
        if hthread:
            k32.CloseHandle(hthread)
        k32.CloseHandle(h)
        print('terminated pid', pid)


if __name__ == '__main__':
    main()
