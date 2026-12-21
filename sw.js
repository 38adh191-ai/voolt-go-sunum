// Şifreli sunumun arka plan çözücüsü (service worker).
//
// Şifre ekranında doğru şifre girilince sayfa bu çalışana anahtarı gönderir.
// Sonra sunumun istediği her dosya (resim, video, gömülü deneme ekranı) için
// "d/<yolun özeti>" adlı şifreli dosyayı indirir, çözer ve tarayıcıya asıl türüyle
// verir. Üst sayfalar (index.html, slaytlar.html) çözülmez; onlar her zaman şifre
// ekranıdır ve kendileri çözülür.
const KAPSAM = new URL('./', self.location).href;
const KAPSAM_YOLU = new URL(KAPSAM).pathname;
const TURLER = {
  html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8',
  json: 'application/json', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg',
  webp: 'image/webp', gif: 'image/gif', ico: 'image/x-icon', mp4: 'video/mp4', webm: 'video/webm',
  woff2: 'font/woff2', txt: 'text/plain; charset=utf-8',
};

let anahtar = null;           // Çözme anahtarı (bellekte).
const cozulmus = new Map();   // yol -> Promise<Uint8Array | null>: aynı dosya iki kez çözülmesin.

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (olay) => olay.waitUntil(self.clients.claim()));

// Anahtar, çalışan kapanıp yeniden açıldığında da bulunsun diye IndexedDB'de tutulur.
function depo(islem, deger) {
  return new Promise((tamam, hata) => {
    const ac = indexedDB.open('voolt-sunum', 1);
    ac.onupgradeneeded = () => ac.result.createObjectStore('anahtar');
    ac.onerror = () => hata(ac.error);
    ac.onsuccess = () => {
      const tx = ac.result.transaction('anahtar', islem === 'yaz' ? 'readwrite' : 'readonly');
      const s = tx.objectStore('anahtar');
      const istek = islem === 'yaz' ? s.put(deger, 'ham') : s.get('ham');
      istek.onsuccess = () => tamam(istek.result);
      istek.onerror = () => hata(istek.error);
    };
  });
}

async function anahtarAl() {
  if (anahtar) return anahtar;
  const ham = await depo('oku');
  if (!ham) return null;
  anahtar = await crypto.subtle.importKey('raw', ham, 'AES-GCM', false, ['decrypt']);
  return anahtar;
}

self.addEventListener('message', (olay) => {
  const veri = olay.data || {};
  const bildir = () => olay.ports[0] && olay.ports[0].postMessage('tamam');
  if (veri.tur === 'anahtar') {
    olay.waitUntil((async () => {
      await depo('yaz', veri.anahtar);
      anahtar = await crypto.subtle.importKey('raw', veri.anahtar, 'AES-GCM', false, ['decrypt']);
      cozulmus.clear();
      bildir();
    })());
  } else if (veri.tur === 'sahiplen') {
    olay.waitUntil(self.clients.claim().then(bildir));
  }
});

async function ozet(yol) {
  const b = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(yol)));
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('').slice(0, 32);
}

// Dosyayı indirip çözer. Şifreli karşılığı yoksa null döner (istek olduğu gibi geçer).
function dosyaGetir(yol) {
  if (!cozulmus.has(yol)) {
    const is = (async () => {
      const k = await anahtarAl();
      if (!k) throw new Error('kilitli');
      const cevap = await fetch(KAPSAM + 'd/' + (await ozet(yol)));
      if (cevap.status === 404) return null;
      if (!cevap.ok) throw new Error('indirilemedi');
      const veri = new Uint8Array(await cevap.arrayBuffer());
      return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: veri.slice(0, 12) }, k, veri.slice(12)));
    })();
    cozulmus.set(yol, is);
    is.catch(() => cozulmus.delete(yol));
  }
  return cozulmus.get(yol);
}

async function cevapVer(istek, yol) {
  let veri;
  try { veri = await dosyaGetir(yol); } catch { return new Response('Kilitli', { status: 403 }); }
  if (!veri) return fetch(istek);
  const tur = TURLER[(yol.split('.').pop() || '').toLowerCase()] || 'application/octet-stream';
  const boy = veri.length;
  // Video oynatıcılar dosyayı parça parça ister (özellikle iPhone); istenen parça verilir.
  const aralik = /^bytes=(\d*)-(\d*)$/.exec(istek.headers.get('range') || '');
  if (aralik) {
    let bas = aralik[1] ? Number(aralik[1]) : boy - Number(aralik[2]);
    let son = aralik[1] && aralik[2] ? Number(aralik[2]) : boy - 1;
    son = Math.min(son, boy - 1);
    if (bas < 0) bas = 0;
    if (bas > son) return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${boy}` } });
    return new Response(veri.slice(bas, son + 1), {
      status: 206,
      headers: { 'Content-Type': tur, 'Content-Range': `bytes ${bas}-${son}/${boy}`, 'Content-Length': String(son - bas + 1), 'Accept-Ranges': 'bytes' },
    });
  }
  return new Response(veri, { headers: { 'Content-Type': tur, 'Content-Length': String(boy), 'Accept-Ranges': 'bytes' } });
}

self.addEventListener('fetch', (olay) => {
  const istek = olay.request;
  if (istek.method !== 'GET' || !istek.url.startsWith(KAPSAM)) return;
  // Üst sayfa açılışları şifre ekranına gider; çözülmez.
  if (istek.mode === 'navigate' && istek.destination === 'document') return;
  const url = new URL(istek.url);
  let yol = decodeURIComponent(url.pathname.slice(KAPSAM_YOLU.length));
  if (yol === '') yol = 'index.html';
  if (yol.startsWith('d/') || yol === 'sw.js') return;
  olay.respondWith(cevapVer(istek, yol));
});
