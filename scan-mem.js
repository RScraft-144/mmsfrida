// Poll app memory for Approov-Token / GraphQL strings and dump surrounding printable strings.
var pats = [
  { name: "Approov-Token", hex: "41 70 70 72 6f 6f 76 2d 54 6f 6b 65 6e" },
  { name: "approov-token", hex: "61 70 70 72 6f 6f 76 2d 74 6f 6b 65 6e" },
  { name: "Approov", hex: "41 70 70 72 6f 6f 76" },
  { name: "graphql", hex: "67 72 61 70 68 71 6c" }
];
var seen = {};
var scanning = false;

function stringsAround(base, size, off) {
  var out = [];
  try {
    var start = Math.max(0, off - 600);
    var end = Math.min(size, off + 1200);
    var buf = base.add(start).readByteArray(end - start);
    var u = new Uint8Array(buf);
    var cur = "";
    for (var i = 0; i < u.length; i++) {
      var c = u[i];
      if (c >= 32 && c < 127) cur += String.fromCharCode(c);
      else {
        if (cur.length >= 6) out.push(cur);
        cur = "";
      }
    }
    if (cur.length >= 6) out.push(cur);
  } catch (e) {}
  return out;
}

function scanOnce() {
  if (scanning) return;
  scanning = true;
  var ranges = Process.enumerateRanges("rw-");
  for (var r = 0; r < ranges.length && r < 4000; r++) {
    var range = ranges[r];
    if (range.size > 256 * 1024 * 1024) continue;
    for (var p = 0; p < pats.length; p++) {
      try {
        var hits = Memory.scanSync(range.base, range.size, pats[p].hex);
        for (var h = 0; h < hits.length && h < 20; h++) {
          var key = hits[h].address.toString() + "|" + pats[p].name;
          if (seen[key]) continue;
          seen[key] = true;
          var ctx = stringsAround(range.base, range.size, hits[h].address.sub(range.base).toInt32());
          console.log("=== HIT " + pats[p].name + " @" + hits[h].address + " (" + range.base + "+" + hits[h].address.sub(range.base) + ")");
          console.log(ctx.join(" || ").substring(0, 2500));
        }
      } catch (e) {}
    }
  }
  scanning = false;
}
console.log("[+] scanner starting");
setInterval(scanOnce, 1500);
