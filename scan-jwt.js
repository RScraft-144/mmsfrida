// Find JWT-like / bearer-looking strings in app memory (Approov tokens are long base64url JWTs).
var seen = {};
function scanOnce() {
  var ranges = Process.enumerateRanges("rw-");
  for (var r = 0; r < ranges.length && r < 4000; r++) {
    var range = ranges[r];
    if (range.size > 256 * 1024 * 1024) continue;
    var hits = [];
    try { hits = Memory.scanSync(range.base, range.size, "65 79 4a"); } catch (e) { continue; } // "eyJ"
    for (var h = 0; h < hits.length && h < 200; h++) {
      try {
        var off = hits[h].address.sub(range.base).toInt32();
        var buf = range.base.add(off).readByteArray(4096);
        var u = new Uint8Array(buf);
        var s = "";
        for (var i = 0; i < u.length; i++) {
          var c = u[i];
          var ok = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 45 || c === 46 || c === 95 || c === 126;
          if (ok) s += String.fromCharCode(c);
          else break;
        }
        if (s.length >= 60 && !seen[s.substring(0, 120)]) {
          seen[s.substring(0, 120)] = true;
          console.log("=== JWT len=" + s.length + " @" + hits[h].address);
          console.log(s.substring(0, 3000));
        }
      } catch (e) {}
    }
    // also find Bearer values
    try {
      var bh = Memory.scanSync(range.base, range.size, "42 65 61 72 65 72 20"); // "Bearer "
      for (var b = 0; b < bh.length && b < 50; b++) {
        try {
          var o2 = bh[b].address.sub(range.base).toInt32();
          var b2 = range.base.add(o2).readByteArray(2048);
          var u2 = new Uint8Array(b2); var s2 = "";
          for (var j = 0; j < u2.length; j++) { var d = u2[j]; if (d >= 32 && d < 127) s2 += String.fromCharCode(d); else break; }
          if (s2.length > 20 && !seen["B" + s2.substring(0, 80)]) { seen["B" + s2.substring(0, 80)] = true; console.log("=== BEARER " + s2.substring(0, 800)); }
        } catch (e) {}
      }
    } catch (e) {}
  }
  console.log("[scan cycle done]");
}
console.log("[+] jwt scanner starting");
setInterval(scanOnce, 2500);
