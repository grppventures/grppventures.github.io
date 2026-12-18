// Portal GRPP Ventures — biblioteca comum (login, criptografia, sessão).
//
// Como a segurança funciona (o repositório é público):
// - Cada pessoa tem um arquivo u/<id>.json. O <id> é um hash do e-mail, então o nome do arquivo não revela quem é.
// - Dentro do arquivo, a lista de ferramentas da pessoa (com os links completos, inclusive a chave depois do "#")
//   fica cifrada com AES-GCM usando uma chave aleatória da pessoa.
// - Essa chave, por sua vez, fica cifrada com a senha da pessoa (PBKDF2, 600 mil iterações).
// - Sem a senha, o arquivo é ilegível: ninguém consegue ver quais ferramentas existem nem os links.

const RAIZ = new URL('..', document.currentScript.src).href; // endereço da página inicial do portal
// O repositório é deduzido do endereço: grppventures.github.io/ → grppventures/grppventures.github.io;
// grppventures.github.io/portal/ → grppventures/portal. Fora do GitHub Pages, usa o padrão.
const CFG = (() => {
  const u = new URL(RAIZ), m = u.hostname.match(/^([^.]+)\.github\.io$/i);
  const owner = m ? m[1] : 'grppventures';
  const seg = u.pathname.split('/').filter(Boolean)[0];
  return { owner, repo: m && seg ? seg : `${owner}.github.io`, branch: 'main', iter: 600000 };
})();

const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const te = new TextEncoder(), td = new TextDecoder();
const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const aleatorio = n => crypto.getRandomValues(new Uint8Array(n));
const normEmail = e => String(e || '').trim().toLowerCase();
const linkSeguro = u => /^https?:\/\//i.test(String(u || '').trim());
const iniciais = nome => String(nome || '?').split(/\s+/).filter(p => p.length > 2 || /^\d/.test(p)).slice(0, 2).map(p => p[0]).join('').toUpperCase() || String(nome || '?')[0].toUpperCase();

async function idDoEmail(email) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode('grpp-portal:' + normEmail(email))));
  return [...h.slice(0, 16)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function chaveDaSenha(senha, saltB64, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(senha), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: unb64(saltB64), iterations: iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const importarChave = kB64 => crypto.subtle.importKey('raw', unb64(kB64), 'AES-GCM', false, ['encrypt', 'decrypt']);
async function cifrar(chave, obj) {
  const iv = aleatorio(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, chave, te.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(new Uint8Array(ct)) };
}
async function decifrar(chave, env) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(env.iv) }, chave, unb64(env.ct));
  return JSON.parse(td.decode(pt));
}
const novaChave = () => b64(aleatorio(32));
async function embrulhar(senha, kB64) {
  const salt = b64(aleatorio(16));
  return { salt, iter: CFG.iter, wrap: await cifrar(await chaveDaSenha(senha, salt, CFG.iter), { k: kB64 }) };
}
async function abrirComSenha(arquivo, senha) {
  const { k } = await decifrar(await chaveDaSenha(senha, arquivo.salt, arquivo.iter), arquivo.wrap);
  return { k, vault: await decifrar(await importarChave(k), arquivo.vault) };
}
async function abrirComChave(arquivo, k) { return decifrar(await importarChave(k), arquivo.vault); }
async function buscarArquivo(id) {
  const r = await fetch(`${RAIZ}u/${id}.json?t=${Date.now()}`, { cache: 'no-store' });
  if (r.status === 404) throw new Error('nao-encontrado');
  if (!r.ok) throw new Error('rede');
  return r.json();
}

// Senha gerada: 3 blocos de 4 caracteres sem letras/números ambíguos (≈ 70 bits).
function gerarSenha() {
  const alf = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const lim = 256 - (256 % alf.length);
  let s = '';
  while (s.length < 12) for (const b of aleatorio(32)) if (b < lim && s.length < 12) s += alf[b % alf.length];
  return s.match(/.{4}/g).join('-');
}

// ---------- Sessão ----------
// Guarda só o id do arquivo e a chave da pessoa. A lista de ferramentas é sempre lida de novo do site,
// então quem perde acesso perde na hora seguinte em que abrir o portal.
const SESSAO = 'grpp-portal-sessao';
function lerSessao() {
  try { return JSON.parse(sessionStorage.getItem(SESSAO) || localStorage.getItem(SESSAO) || 'null'); } catch { return null; }
}
function salvarSessao(s, manter) {
  try {
    if (manter) { localStorage.setItem(SESSAO, JSON.stringify(s)); sessionStorage.removeItem(SESSAO); }
    else { sessionStorage.setItem(SESSAO, JSON.stringify(s)); localStorage.removeItem(SESSAO); }
  } catch { }
}
function atualizarSessao(s) {
  try { (localStorage.getItem(SESSAO) ? localStorage : sessionStorage).setItem(SESSAO, JSON.stringify(s)); } catch { }
}
function sair() {
  try { for (const st of [sessionStorage, localStorage]) for (const k of Object.keys(st)) if (k.startsWith('grpp-portal-')) st.removeItem(k); } catch { }
}
