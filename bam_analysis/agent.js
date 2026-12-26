// Frida agent for BamParser++ dynamic lab: registry hooks + window tree reader + UI command poster.
'use strict';
const G = (n) => Module.getGlobalExportByName(n);
const SendMessageW = new NativeFunction(G('SendMessageW'), 'pointer', ['pointer', 'uint32', 'pointer', 'pointer']);
const PostMessageW = new NativeFunction(G('PostMessageW'), 'int', ['pointer', 'uint32', 'pointer', 'pointer']);
const EnumWindows = new NativeFunction(G('EnumWindows'), 'int', ['pointer', 'pointer']);
const EnumChildWindows = new NativeFunction(G('EnumChildWindows'), 'int', ['pointer', 'pointer', 'pointer']);
const GetWindowThreadProcessId = new NativeFunction(G('GetWindowThreadProcessId'), 'uint32', ['pointer', 'pointer']);
const GetClassNameW = new NativeFunction(G('GetClassNameW'), 'int', ['pointer', 'pointer', 'int']);
const GetWindowTextW = new NativeFunction(G('GetWindowTextW'), 'int', ['pointer', 'pointer', 'int']);
const IsWindowVisible = new NativeFunction(G('IsWindowVisible'), 'int', ['pointer']);
const GetDlgCtrlID = new NativeFunction(G('GetDlgCtrlID'), 'int', ['pointer']);
const GetParent = new NativeFunction(G('GetParent'), 'pointer', ['pointer']);
const GetWindowRect = new NativeFunction(G('GetWindowRect'), 'int', ['pointer', 'pointer']);
const IsWindowEnabled = new NativeFunction(G('IsWindowEnabled'), 'int', ['pointer']);
const mypid = Process.id;
const NIL = ptr(0);
const REPL = __REPL__;
const REPL_LEN = REPL.length;
const replBuf = Memory.allocUtf16String(REPL);
const replUs = Memory.alloc(16);
replUs.writeU16(REPL_LEN * 2, 0);
replUs.writeU16((REPL_LEN + 1) * 2, 2);
replUs.add(8).writePointer(replBuf);

function L(s) { send({ t: 'log', m: String(s) }); }
function hex(n) { return '0x' + (n >>> 0).toString(16); }
function readUs(usp) {
  try {
    const len = usp.readU16();
    const buf = usp.add(8).readPointer();
    if (buf.isNull() || !len) return '';
    return buf.readUtf16String(len >> 1);
  } catch (e) { return ''; }
}
const keyPaths = new Map();
function pathFor(h) {
  const k = h.toString();
  return keyPaths.has(k) ? keyPaths.get(k) : ('?' + k);
}

const ntdll = 'ntdll.dll';
const NtQueryKey = new NativeFunction(G('NtQueryKey'), 'int32', ['pointer', 'uint32', 'pointer', 'uint32', 'pointer']);

function hookOpen(name) {
  const a = G(name);
  Interceptor.attach(a, {
    onEnter(args) {
      this.oa = args[2];
      this.ph = args[0];
      this.name = '';
      try {
        const oa = args[2];
        const usp = oa.add(16).readPointer();
        if (usp.isNull()) return;
        let s = readUs(usp);
        const root = oa.add(8).readPointer();
        this.root = root;
        if (!root.isNull() && !s.startsWith('\\')) {
          this.rel = s;
          s = pathFor(root) + '\\' + s;
        }
        this.name = s;
        if (/services\\bam\\state\\usersettings$/i.test(s)) {
          this.origRoot = root; this.origUs = usp;
          oa.add(8).writePointer(NIL); oa.add(16).writePointer(replUs);
          this.patched = true;
          this.name = 'FAKE:' + s;
          L('REPLACED ' + name + ' ' + s);
        } else {
          const m = /services\\bam\\state\\usersettings(\\.*)$/i.exec(s);
          if (m && /^\\S-1-5-21-[0-9\-]+$/i.test(m[1])) {
            const full = REPL + m[1];
            this.origRoot = root; this.origUs = usp;
            this.newBuf = Memory.allocUtf16String(full);
            this.newUs = Memory.alloc(16);
            this.newUs.writeU16(full.length * 2, 0);
            this.newUs.writeU16((full.length + 1) * 2, 2);
            this.newUs.add(8).writePointer(this.newBuf);
            oa.add(8).writePointer(NIL); oa.add(16).writePointer(this.newUs);
            this.patched = true;
            this.name = 'FAKE:' + s;
            L('REPLACED-SUB ' + name + ' ' + s);
          }
        }
      } catch (e) { L(name + ' enter err ' + e); }
    },
    onLeave(retval) {
      if (this.patched) {
        try { this.oa.add(8).writePointer(this.origRoot); this.oa.add(16).writePointer(this.origUs); } catch (e) {}
      }
      const st = retval.toInt32() >>> 0;
      let hstr = '';
      if (st === 0) {
        try {
          const h = this.ph.readPointer();
          hstr = h.toString();
          if (this.patched) keyPaths.set(hstr, this.name);
          else if (this.name) keyPaths.set(hstr, this.name);
        } catch (e) {}
      }
      if (this.name && (/bam/i.test(this.name) || this.patched || st !== 0)) {
        L('OPEN ' + name + ' st=' + hex(st) + ' h=' + hstr + ' name=' + this.name);
      }
    }
  });
  L('hooked ' + name);
}
hookOpen('NtOpenKeyEx');
hookOpen('NtOpenKey');

function hookCreate() {
  const a = G('NtCreateKey');
  Interceptor.attach(a, {
    onEnter(args) { this.ph = args[0]; this.oa = args[2]; this.name = ''; try { const usp = args[2].add(16).readPointer(); if (!usp.isNull()) this.name = readUs(usp); } catch (e) {} },
    onLeave(retval) {
      const st = retval.toInt32() >>> 0;
      if (this.name && /bam/i.test(this.name)) L('CREATKEY st=' + hex(st) + ' name=' + this.name);
    }
  });
}
hookCreate();

const NtQueryValueKey = G('NtQueryValueKey');
Interceptor.attach(NtQueryValueKey, {
  onEnter(args) { this.h = args[0]; this.us = args[1]; this.cls = args[2].toInt32(); this.buf = args[3]; this.len = args[4].toInt32(); this.nm = readUs(args[1]); },
  onLeave(retval) {
    const st = retval.toInt32() >>> 0;
    const p = pathFor(this.h);
    if (!/bam|FAKE/i.test(p) && !/bam/i.test(this.nm)) return;
    let extra = '';
    if (st === 0 && this.cls === 2 && !this.buf.isNull()) {
      try {
        const type = this.buf.add(4).readU32();
        const doff = this.buf.add(8).readU32();
        const dlen = this.buf.add(12).readU32();
        const nameLen = this.buf.add(16).readU32();
        const name = this.buf.add(20).readUtf16String(nameLen >> 1);
        let data = '';
        if (doff && dlen) {
          const n = Math.min(dlen, 64);
          const arr = new Uint8Array(this.buf.add(doff).readByteArray(n));
          data = Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
        }
        extra = ' vtype=' + type + ' vlen=' + dlen + ' vname=' + name + ' data=' + data;
      } catch (e) { extra = ' err=' + e; }
    }
    L('QRYVAL st=' + hex(st) + ' key=' + p + ' name=' + this.nm + ' cls=' + this.cls + ' len=' + this.len + extra);
  }
});

Interceptor.attach(G('NtEnumerateValueKey'), {
  onEnter(args) { this.h = args[0]; this.idx = args[1].toInt32(); this.cls = args[2].toInt32(); this.res = args[3]; this.len = args[4].toInt32(); },
  onLeave(retval) {
    const st = retval.toInt32() >>> 0;
    const p = pathFor(this.h);
    if (!/bam|FAKE/i.test(p)) return;
    let extra = '';
    if (st === 0 && this.cls === 2 && !this.res.isNull()) {
      try {
        const type = this.res.add(4).readU32();
        const doff = this.res.add(8).readU32();
        const dlen = this.res.add(12).readU32();
        const nameLen = this.res.add(16).readU32();
        const name = this.res.add(20).readUtf16String(nameLen >> 1);
        let data = '';
        if (doff && dlen) {
          const n = Math.min(dlen, 64);
          const arr = new Uint8Array(this.res.add(doff).readByteArray(n));
          data = Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
        }
        extra = ' vtype=' + type + ' vlen=' + dlen + ' vname=' + name + ' data=' + data;
      } catch (e) { extra = ' err=' + e; }
    } else if (st === 0 && this.cls === 0) {
      try { const nl = this.res.add(8).readU32(); extra = ' vname=' + this.res.add(12).readUtf16String(nl >> 1); } catch (e) {}
    }
    L('ENUMVAL st=' + hex(st) + ' key=' + p + ' idx=' + this.idx + ' cls=' + this.cls + extra);
  }
});

Interceptor.attach(G('NtEnumerateKey'), {
  onEnter(args) { this.h = args[0]; this.idx = args[1].toInt32(); this.cls = args[2].toInt32(); this.res = args[3]; },
  onLeave(retval) {
    const st = retval.toInt32() >>> 0;
    const p = pathFor(this.h);
    if (!/bam|FAKE/i.test(p)) return;
    let nm = '';
    if (st === 0) {
      try {
        if (this.cls === 0) { const nl = this.res.add(12).readU32(); nm = this.res.add(16).readUtf16String(nl >> 1); }
        else if (this.cls === 1) { const nl = this.res.add(20).readU32(); nm = this.res.add(24).readUtf16String(nl >> 1); }
      } catch (e) { nm = 'err ' + e; }
    }
    L('ENUMKEY st=' + hex(st) + ' key=' + p + ' idx=' + this.idx + ' cls=' + this.cls + ' name=' + nm);
  }
});

// ---------------- file / device / SCM tracing ----------------
function hookNtOpenFile(name) {
  const a = G(name);
  Interceptor.attach(a, {
    onEnter(args) {
      this.oa = args[2]; this.name = '';
      try {
        const usp = args[2].add(16).readPointer();
        if (!usp.isNull()) this.name = readUs(usp);
      } catch (e) {}
      this.interesting = /harddiskvolume|\\\\\?\\|physicaldrive|\\Device\\Harddisk|\\Device\\CdRom|\\Device\\Floppy|\\Device\\MountPoint|\\??\\[A-Za-z]:/i.test(this.name);
      if (this.interesting) L('FILEOPEN-ENTER ' + name + ' ' + this.name);
    },
    onLeave(retval) {
      if (this.interesting) L('FILEOPEN ' + name + ' st=' + hex(retval.toInt32() >>> 0) + ' name=' + this.name);
    }
  });
}
hookNtOpenFile('NtCreateFile');
hookNtOpenFile('NtOpenFile');

function hookIoctl(name) {
  const a = G(name);
  Interceptor.attach(a, {
    onEnter(args) {
      this.code = args[5].toUInt32 ? args[5].toUInt32() : args[5].toInt32();
      this.h = args[0];
      this.inbuf = args[6]; this.inlen = args[7].toInt32();
      const m = (this.code >>> 16) & 3;
      this.dev = (this.code >>> 16) & 0xffff;
      this.fn = (this.code >>> 2) & 0xfff;
      this.interesting = (this.dev === 9 || this.dev === 7 || this.dev === 45 || this.dev === 0x2d || /bam/i.test(pathFor(this.h)));
      if (this.interesting) L('IOCTL ' + name + ' code=0x' + (this.code >>> 0).toString(16) + ' dev=' + this.dev + ' fn=0x' + this.fn.toString(16) + ' method=' + m + ' key=' + pathFor(this.h));
    },
    onLeave(retval) {
      if (this.interesting) L('IOCTL-RET ' + name + ' code=0x' + (this.code >>> 0).toString(16) + ' st=' + hex(retval.toInt32() >>> 0));
    }
  });
}
hookIoctl('NtDeviceIoControlFile');
hookIoctl('NtFsControlFile');

function hookAdvapi(name, idx) {
  let fn = null;
  try { fn = Process.getModuleByName('advapi32.dll').getExportByName(name); } catch (e) {}
  if (!fn) { try { fn = Module.getGlobalExportByName(name); } catch (e) {} }
  if (!fn) return;
  Interceptor.attach(fn, {
    onEnter(args) {
      this.args = [];
      for (let i = 0; i < 4; i++) {
        try {
          const v = args[i];
          if (i === idx) this.name = v.readUtf16String();
        } catch (e) {}
      }
    },
    onLeave(retval) {
      L('ADVAPI ' + name + ' ret=' + hex(retval.toInt32 ? retval.toInt32() : 0) + (this.name ? ' name=' + this.name : ''));
    }
  });
}
try {
  hookAdvapi('OpenSCManagerW', 1);
  hookAdvapi('OpenServiceW', 1);
  hookAdvapi('QueryServiceStatus', 1);
  hookAdvapi('QueryServiceStatusEx', 1);
  hookAdvapi('QueryServiceConfigW', 1);
  hookAdvapi('StartServiceW', 1);
  hookAdvapi('ControlService', 1);
} catch (e) { L('advapi hook err ' + e); }

// ---------------- per-file metadata query tracing ----------------
function pathMatch(s) { return /bam_analysis|modtest|testfiles|exttest/i.test(s || ''); }
const fileHandles = new Map();
try {
  const CreateFileW = G('CreateFileW');
  Interceptor.attach(CreateFileW, {
    onEnter(args) { try { this.p = args[0].readUtf16String(); } catch (e) { this.p = ''; } this.acc = args[1].toInt32(); this.sh = args[4].toInt32(); },
    onLeave(retval) {
      if (pathMatch(this.p)) {
        const h = retval.toString();
        if (retval.toInt32() !== -1) fileHandles.set(h, this.p);
        L('CFW st=' + hex(retval.toInt32()) + ' acc=0x' + (this.acc >>> 0).toString(16) + ' sh=' + this.sh + ' p=' + this.p);
      }
    }
  });
} catch (e) { L('cfw hook err ' + e); }
function ftStr(p) { try { return p.readU64().toString(); } catch (e) { return '?'; } }
try {
  Interceptor.attach(G('GetFileTime'), {
    onEnter(args) { this.h = args[0].toString(); this.p = fileHandles.get(this.h) || ''; this.c = args[1]; this.a = args[2]; this.w = args[3]; },
    onLeave(retval) {
      if (this.p) L('GETFT ret=' + retval.toInt32() + ' c=' + (this.c.isNull() ? '' : ftStr(this.c)) + ' a=' + (this.a.isNull() ? '' : ftStr(this.a)) + ' w=' + (this.w.isNull() ? '' : ftStr(this.w)) + ' p=' + this.p);
    }
  });
} catch (e) { L('getft hook err ' + e); }
try {
  Interceptor.attach(G('GetFileInformationByHandle'), {
    onEnter(args) { this.h = args[0].toString(); this.p = fileHandles.get(this.h) || ''; this.buf = args[1]; },
    onLeave(retval) {
      if (this.p && retval.toInt32() !== 0) {
        try {
          L('GFIBH ret=' + retval.toInt32() + ' attr=0x' + this.buf.readU32().toString(16) + ' c=' + this.buf.add(4).readU64() + ' a=' + this.buf.add(12).readU64() + ' w=' + this.buf.add(20).readU64() + ' size=' + this.buf.add(36).readU32() + ' p=' + this.p);
        } catch (e) { L('GFIBH err ' + e); }
      }
    }
  });
} catch (e) { L('gfibh hook err ' + e); }
try {
  Interceptor.attach(G('GetFileInformationByHandleEx'), {
    onEnter(args) { this.h = args[0].toString(); this.p = fileHandles.get(this.h) || ''; this.cls = args[1].toInt32(); this.buf = args[2]; this.len = args[3].toInt32(); },
    onLeave(retval) {
      if (this.p) L('GFIEX ret=' + retval.toInt32() + ' cls=' + this.cls + ' len=' + this.len + ' p=' + this.p);
    }
  });
} catch (e) { L('gfiex hook err ' + e); }
try {
  Interceptor.attach(G('NtQueryInformationFile'), {
    onEnter(args) { this.h = args[0].toString(); this.p = fileHandles.get(this.h) || ''; this.cls = args[4].toInt32(); this.buf = args[2]; this.len = args[3].toInt32(); },
    onLeave(retval) {
      if (this.p) L('NQIF st=' + hex(retval.toInt32() >>> 0) + ' cls=' + this.cls + ' len=' + this.len + ' p=' + this.p);
    }
  });
} catch (e) { L('nqif hook err ' + e); }
try {
  const GetFileAttributesExW = G('GetFileAttributesExW');
  Interceptor.attach(GetFileAttributesExW, {
    onEnter(args) { try { this.p = args[0].readUtf16String(); } catch (e) { this.p = ''; } this.lvl = args[1].toInt32(); },
    onLeave(retval) { if (pathMatch(this.p)) L('GFAE ret=' + retval.toInt32() + ' lvl=' + this.lvl + ' p=' + this.p); }
  });
} catch (e) { L('gfae hook err ' + e); }
try {
  const GetFileAttributesW = G('GetFileAttributesW');
  Interceptor.attach(GetFileAttributesW, {
    onEnter(args) { try { this.p = args[0].readUtf16String(); } catch (e) { this.p = ''; } },
    onLeave(retval) { if (pathMatch(this.p)) L('GFA ret=' + hex(retval.toInt32()) + ' p=' + this.p); }
  });
} catch (e) { L('gfa hook err ' + e); }
try {
  const FindFirstFileExW = G('FindFirstFileExW');
  Interceptor.attach(FindFirstFileExW, {
    onEnter(args) { try { this.p = args[0].readUtf16String(); } catch (e) { this.p = ''; } },
    onLeave(retval) { if (pathMatch(this.p)) L('FFFE st=' + hex(retval.toInt32()) + ' p=' + this.p); }
  });
} catch (e) { L('fffe hook err ' + e); }
try {
  const NtQueryInformationFile = G('NtQueryInformationFile');
  Interceptor.attach(NtQueryInformationFile, {
    onEnter(args) { this.cls = args[4].toInt32(); this.p = pathFor(args[0]); },
    onLeave(retval) { if (pathMatch(this.p)) L('NQIF st=' + hex(retval.toInt32()) + ' cls=' + this.cls + ' p=' + this.p); }
  });
} catch (e) { L('nqif hook err ' + e); }

// ---------------- window tree + RPC ----------------
function wcls(h) { const b = Memory.alloc(512); GetClassNameW(h, b, 256); return b.readUtf16String(); }
function wcap(h) { const b = Memory.alloc(2048); GetWindowTextW(h, b, 1024); return b.readUtf16String(); }
function wrect(h) { const r = Memory.alloc(16); GetWindowRect(h, r); return [r.readS32(), r.add(4).readS32(), r.add(8).readS32(), r.add(12).readS32()]; }
function getEdText(h) { const b = Memory.alloc(65536); const n = SendMessageW(h, 0x000D, ptr(32768), b).toInt32(); return n > 0 ? b.readUtf16String() : ''; }
function getLv(h) {
  const n = SendMessageW(h, 0x1004, NIL, NIL).toInt32();
  const hh = SendMessageW(h, 0x101F, NIL, NIL);
  const cols = [];
  if (!hh.isNull()) {
    const ncol = SendMessageW(hh, 0x1200, NIL, NIL).toInt32();
    for (let c = 0; c < ncol; c++) {
      const hd = Memory.alloc(128); hd.writeByteArray(new Uint8Array(128)); hd.writeU32(2);
      const buf = Memory.alloc(1024); buf.writeU16(0); hd.add(8).writePointer(buf); hd.add(24).writeU32(256);
      SendMessageW(hh, 0x120B, ptr(c), hd);
      cols.push(buf.readUtf16String());
    }
  }
  const rows = [];
  for (let r = 0; r < Math.min(n, 1000); r++) {
    const row = [];
    for (let c = 0; c < Math.max(cols.length, 1); c++) {
      const lv = Memory.alloc(128); lv.writeByteArray(new Uint8Array(128)); lv.add(8).writeU32(c);
      const buf = Memory.alloc(8192); buf.writeU16(0); lv.add(24).writePointer(buf); lv.add(32).writeU32(4096);
      SendMessageW(h, 0x1073, ptr(r), lv);
      row.push(buf.readUtf16String());
    }
    rows.push(row);
  }
  return { n, cols, rows };
}
function desc(h) {
  const c = wcls(h);
  const o = { h: h.toString(), cls: c, id: GetDlgCtrlID(h), cap: wcap(h), vis: IsWindowVisible(h) !== 0, en: IsWindowEnabled(h) !== 0, rect: wrect(h) };
  if (c === 'Edit') o.text = getEdText(h);
  if (c === 'SysListView32') o.lv = getLv(h);
  return o;
}
rpc.exports = {
  snap() {
    const out = [];
    const cb = new NativeCallback(function (h, l) {
      const p = Memory.alloc(4); GetWindowThreadProcessId(h, p);
      if (p.readU32() !== mypid) return 1;
      const w = desc(h);
      if (!w.vis) return 1;
      const kids = [];
      const ccb = new NativeCallback(function (ch, l2) { kids.push(desc(ch)); return 1; }, 'int', ['pointer', 'pointer']);
      EnumChildWindows(h, ccb, NIL);
      out.push({ top: w, kids });
      return 1;
    }, 'int', ['pointer', 'pointer']);
    EnumWindows(cb, NIL);
    return JSON.stringify(out);
  },
  postCommand(hs) {
    const h = ptr(hs);
    const par = GetParent(h);
    const id = GetDlgCtrlID(h);
    const r = PostMessageW(par, 0x0111, ptr(id & 0xffff), h);
    return r;
  },
  postMsg(hs, msg, wp, lp) {
    return PostMessageW(ptr(hs), msg, ptr(wp), ptr(lp));
  },
  key(hs, vk) {
    const h = ptr(hs);
    PostMessageW(h, 0x0100, ptr(vk), ptr(1));
    PostMessageW(h, 0x0101, ptr(vk), ptr(0xC0000001));
    return 1;
  },
  sel(hs, idx) {
    // select listview item via LVM_SETITEMSTATE (0x102B) - needs in-process memory for LVITEM
    const h = ptr(hs);
    const lv = Memory.alloc(128); lv.writeByteArray(new Uint8Array(128));
    lv.writeU32(0x3); // LVIF_STATE
    lv.add(12).writeU32(0x3); // state
    lv.add(16).writeU32(0xF); // stateMask
    SendMessageW(h, 0x102B, ptr(idx), lv);
    return 1;
  },
  log(s) { L(s); return 1; }
};
L('agent ready; repl=' + REPL);

