// Sunucunun Config API erişim kaydından (ConfigApiAccess, plugin/RequestLog.kt)
// config isteklerini sayar: "bu adımda telefon config çekti mi?" sorusunun
// sunucu tarafındaki kanıtı. Kayıt container'ın stdout'unda; satır biçimi:
//   … ConfigApiAccess - [default-tls :8081] 200 OK GET /api/v1/certificate-config from … in 3ms
const { execFileSync } = require('child_process');
const env = require('./env');

/** [sinceMs]'den (epoch ms) bu yana container'ın Config API'ye gelen config istekleri (satırlar). */
function since(sinceMs, container = env.CONTAINER) {
  const iso = new Date(sinceMs).toISOString();
  let out;
  try {
    out = execFileSync('docker', ['logs', '--since', iso, container], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 });
  } catch (e) {
    out = `${e.stdout || ''}${e.stderr || ''}`;
  }
  return out.split('\n').filter((l) => l.includes('ConfigApiAccess') && l.includes('GET /api/v1/certificate-config'));
}

module.exports = { since };
