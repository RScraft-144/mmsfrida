// Redirect Flutter/Dart BoringSSL CA loads to the mitmproxy CA (no root).
var CA_PEM = '-----BEGIN CERTIFICATE-----\nMIIDNTCCAh2gAwIBAgIUYchtgbQwkZdHpLImrWDY3RskETAwDQYJKoZIhvcNAQEL\nBQAwKDESMBAGA1UEAwwJbWl0bXByb3h5MRIwEAYDVQQKDAltaXRtcHJveHkwHhcN\nMjYxMjA5MTMzMDExWhcNMzYxMjA2MTMzMDExWjAoMRIwEAYDVQQDDAltaXRtcHJv\neHkxEjAQBgNVBAoMCW1pdG1wcm94eTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC\nAQoCggEBAOs0Nf6X4gy2tFCb2gjDWN/vwqjaIU3TfOza1yPjaUAFUi/bKpPe0jH+\nGvPFGFWhtCNxaW/cVSbmnspxAKPUKqqAR+CbJr56cTS+CzF1WG9F+J615X12jqzm\ncO1ANR4XmHxQJ8oAg82JypymWuQfjUFyEUt02bvSPHW/eCAJ63UGS9orOOLMluRp\nAd3lUs7f6WL7epadu5drtLLdxolkksZmXVkcE1AvOE7ZVCgWF2evFN7BNggto6h/\nUpitPU4lQSGJARw8J1QXAPTu9XqFDje4Um7Sxg+pdxqKtdiC2feja9A6wACadl98\n8M+gEmn+QEddXiIf0EI8in7Jn37MV9UCAwEAAaNXMFUwDwYDVR0TAQH/BAUwAwEB\n/zATBgNVHSUEDDAKBggrBgEFBQcDATAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYE\nFJXCJaleIF84W514JnNVTrxt8An2MA0GCSqGSIb3DQEBCwUAA4IBAQAVFp6GoI4J\nSFn+5a/uRBzumGA0hGjIEDFl/kkCILOr93i9LjlUjTY3JiPKrJ9T8YAP1DFOPJHR\nRM9Jfs9VukwLvBjTDo1+VBTGeZzLCOlitwWsT6/PKbn1rCS/eAMLmp7W0Sv24l9c\nbQO3YNxuRf2Z2CltBiwxybah7rxlGlMkK/+bMXMFmidexFypRc5DxzyEUS/sZ1vJ\nhWZcF80/6iFI3y6f0k1A2zjhOpnRZiN2MipIn4yWYNK837Msq9x7Sls1DTyxhu6F\nDgJaujsqinTRGo289/GVDGmcXD36ESobaK/c4QyRYdXqQFcBsVdVMd5zohUMun3N\n0K5AdmSAlQuZ\n-----END CERTIFICATE-----\n';
var CA_PATH = "/data/user/0/pl.mediamarkt/cache/mitm-ca.pem";
var PREFIXES = [
  "/apex/com.android.conscrypt/cacerts/",
  "/system/etc/security/cacerts/",
  "/data/misc/user/0/cacerts-added/",
  "/data/misc/user/0/cacerts-removed/"
];
var hits = 0;

function writeCa() {
  var openFn = new NativeFunction(Module.findGlobalExportByName("open"), "int", ["pointer", "int", "int"]);
  var writeFn = new NativeFunction(Module.findGlobalExportByName("write"), "long", ["int", "pointer", "ulong"]);
  var closeFn = new NativeFunction(Module.findGlobalExportByName("close"), "int", ["int"]);
  var fd = openFn(Memory.allocUtf8String(CA_PATH), 0x241, 420);
  if (fd < 0) { console.log("[!] cannot create CA file: " + fd); return; }
  writeFn(fd, Memory.allocUtf8String(CA_PEM), CA_PEM.length);
  closeFn(fd);
  console.log("[+] CA file written: " + CA_PATH);
}
function isCa(p) {
  if (!p) return false;
  for (var i = 0; i < PREFIXES.length; i++) if (p.indexOf(PREFIXES[i]) === 0) return true;
  return false;
}
function repl() { return Memory.allocUtf8String(CA_PATH); }

function hookOpen(name, idx) { // idx 0 for open/fopen, 1 for openat/faccessat
  var a = Module.findGlobalExportByName(name);
  if (!a) { console.log("[!] missing " + name); return; }
  Interceptor.attach(a, {
    onEnter: function (args) {
      var p = null;
      try { p = args[idx].readCString(); } catch (e) { return; }
      if (isCa(p)) { this.r = true; hits++; console.log("[redirect:" + name + " #" + hits + "] " + p); args[idx] = repl(); }
    }
  });
  console.log("[+] hooked " + name);
}
function hookAccess(name, idx, ret) { // retval 0 = exists
  var a = Module.findGlobalExportByName(name);
  if (!a) { console.log("[!] missing " + name); return; }
  Interceptor.attach(a, {
    onEnter: function (args) {
      try { this.p = args[idx].readCString(); } catch (e) { this.p = null; }
    },
    onLeave: function (rv) {
      if (isCa(this.p)) {
        var rem = this.p.indexOf("cacerts-removed/") >= 0;
        rv.replace(rem ? -1 : ret);
        console.log("[access:" + name + " -> " + (rem ? -1 : ret) + "] " + this.p);
      }
    }
  });
  console.log("[+] hooked " + name);
}

writeCa();
hookOpen("open", 0);
hookOpen("openat", 1);
hookOpen("fopen", 0);
hookAccess("access", 0, 0);
hookAccess("faccessat", 1, 0);
console.log("[+] CA redirect active");
