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
const logoValido = p => /^logos\/[a-f0-9]{16}\.(webp|png)$/.test(String(p || ''));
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

// ---------- Dashboards de evento: leitura ao vivo ----------
// O link completo do dashboard traz a chave depois do "#". Com ela, o portal lê o data.enc do dashboard
// e mostra faturamento e ingressos na capa, sem a chave nunca sair do navegador.
const RE_EVENTO = /\/dashboards-festas-site\/f\/[^/]+\/?(index\.html)?#./;
const ehEvento = f => f.tipo === 'evento' || (f.tipo == null && RE_EVENTO.test(f.url || ''));
const b64u = s => unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4));
async function dadosEvento(url) {
  const u = new URL(url), chave = u.hash.slice(1);
  if (!chave) throw new Error('sem-chave');
  const base = u.origin + u.pathname.replace(/[^/]*$/, '');
  const r = await fetch(base + 'data.enc?t=' + Date.now(), { cache: 'no-store' });
  if (!r.ok) throw new Error('sem-dados');
  const env = await r.json();
  const k = await crypto.subtle.importKey('raw', b64u(chave), 'AES-GCM', false, ['decrypt']);
  const d = JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64u(env.iv) }, k, b64u(env.ct))));
  const t = d.totais || {}, f = d.festa || {}, P = (d.custos && d.custos.premissas) || {};
  return { nome: f.nome, data: f.data_evento || null, receita: t.receita_bruta ?? null, ingressos: t.ingressos ?? null,
    meta: P.pax_projetada || null, atualizado: d.atualizado_em || null };
}
// ---------- Dashboards de patrocínio (repositório dashboards-marcas) ----------
// Três formatos: data.json aberto; data.enc com a chave no link (#); data.enc protegido por senha.
// As contas seguem as do próprio dashboard, para os números da capa baterem com os de dentro.
const RE_MARCA = /\/dashboards-marcas\/[^/#?]+/;
const ehPatrocinio = f => f.tipo === 'patrocinio' || ((f.tipo == null || f.tipo === 'link') && RE_MARCA.test(f.url || ''));
const baseDoLink = url => { const u = new URL(url); return u.origin + u.pathname.replace(/[^/]*$/, ''); };
async function abrirEnvelope(env, segredo) {
  let k;
  if (env.salt) {
    const b = await crypto.subtle.importKey('raw', te.encode(segredo), 'PBKDF2', false, ['deriveKey']);
    k = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: b64u(env.salt), iterations: env.iter }, b, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  } else k = await crypto.subtle.importKey('raw', b64u(segredo), 'AES-GCM', false, ['decrypt']);
  return JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64u(env.iv) }, k, b64u(env.ct))));
}
async function dadosPatrocinio(url, senha) {
  const base = baseDoLink(url), hash = new URL(url).hash.slice(1);
  let D;
  const r = await fetch(base + 'data.json?t=' + Date.now(), { cache: 'no-store' });
  if (r.ok) D = await r.json();
  else {
    const r2 = await fetch(base + 'data.enc?t=' + Date.now(), { cache: 'no-store' });
    if (!r2.ok) throw new Error('sem-dados');
    const env = await r2.json();
    if (env.salt && !senha) throw new Error('precisa-senha');
    D = await abrirEnvelope(env, env.salt ? senha : hash);
  }
  const d = new Date(), hoje = d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
  const status = e => {
    const s = (e.status || '').toLowerCase();
    if (s) {
      if (/entreg|conclu|finaliz/.test(s)) return 'entregue';
      if (/agend|confirm|futuro|previst/.test(s)) return 'agendado';
      if (/realiz|produ|pend/.test(s)) return 'realizado';
    }
    if (e.data && e.data > hoje) return 'agendado';
    return e.pos_evento && e.pos_evento.url ? 'entregue' : 'realizado';
  };
  // Marcas com mais de um contrato (ex.: Diageo: Johnnie Walker e Smirnoff Ice) trazem "contratos".
  // Se o link aponta para um contrato (?c=<id>), a capa mostra só ele.
  const pedido = new URL(url).searchParams.get('c');
  const fontes = D.contratos && D.contratos.length
    ? D.contratos.filter(c => !pedido || c.id === pedido).map(c => ({ nome: c.nome, eventos: c.eventos || [], unidade: c.unidade }))
    : [{ nome: D.marca && D.marca.nome, eventos: D.eventos || [], unidade: D.unidade }];
  const contratos = fontes.map(c => {
    const ev = c.eventos.map(e => ({ ...e, st: status(e) }));
    const feitos = ev.filter(e => e.st !== 'agendado');
    const proximo = ev.filter(e => e.st === 'agendado' && e.data).sort((a, b) => a.data.localeCompare(b.data))[0];
    const un = c.unidade;
    return {
      nome: c.nome, total: ev.length, entregues: ev.filter(e => e.st === 'entregue').length, realizados: feitos.length,
      volume: feitos.filter(e => e.pax && e.volume != null).reduce((a, e) => a + e.volume, 0),
      unidade: typeof un === 'string' ? un : un && un.nome ? un.nome : null,
      proximo: proximo ? { nome: proximo.evento, data: proximo.data } : null,
    };
  });
  const somar = k => contratos.reduce((a, c) => a + c[k], 0);
  const proximo = contratos.map(c => c.proximo).filter(Boolean).sort((a, b) => a.data.localeCompare(b.data))[0] || null;
  const logoNome = (pedido && D.contratos && (D.contratos.find(c => c.id === pedido) || {}).logo) || (D.marca && D.marca.logo) || 'marca';
  return {
    nome: pedido && contratos[0] ? contratos[0].nome : D.marca && D.marca.nome, periodo: D.periodo || '',
    contratos, total: somar('total'), entregues: somar('entregues'), realizados: somar('realizados'),
    volume: contratos.length === 1 ? contratos[0].volume : null, unidade: contratos.length === 1 ? contratos[0].unidade : null,
    proximo, atualizado: D.atualizado_em || null, logo: base + logoNome + '.png',
  };
}

// Logo que vem do dashboard: fundo escuro se o logo for claro (feito para fundo escuro), branco se for escuro/colorido.
function fundoDoLogo(img) {
  try {
    const c = document.createElement('canvas'), w = c.width = Math.min(64, img.naturalWidth || 64), h = c.height = Math.min(64, img.naturalHeight || 64);
    const g = c.getContext('2d'); g.drawImage(img, 0, 0, w, h);
    const px = g.getImageData(0, 0, w, h).data; let soma = 0, n = 0;
    for (let i = 0; i < px.length; i += 4) if (px[i + 3] > 128) { soma += 0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2]; n++; }
    if (n && soma / n > 170) img.parentNode && img.parentNode.classList.add('escuro');
  } catch { }
}

const brlCurto = v => v == null ? '—' : v >= 1e6 ? 'R$ ' + (v / 1e6).toLocaleString('pt-BR', { maximumFractionDigits: 1 }) + ' mi'
  : v >= 1e4 ? 'R$ ' + (v / 1e3).toLocaleString('pt-BR', { maximumFractionDigits: 1 }) + ' mil'
  : v.toLocaleString('pt-BR', { style: 'currency', currency: 'BRL', maximumFractionDigits: 0 });
const numBR = v => v == null ? '—' : Math.round(v).toLocaleString('pt-BR');
function diasAte(dataISO) {
  if (!dataISO) return null;
  const hoje = new Date(); hoje.setHours(12, 0, 0, 0);
  return Math.round((new Date(dataISO + 'T12:00:00') - hoje) / 864e5);
}
function haQuanto(iso) {
  if (!iso) return '';
  const min = Math.round((Date.now() - new Date(iso)) / 60000);
  return min < 1 ? 'agora' : min < 60 ? `há ${min} min` : min < 1440 ? `há ${Math.round(min / 60)} h` : `há ${Math.round(min / 1440)} dias`;
}

// ---------- Preferências da pessoa (arquivar / remover) ----------
// Ficam neste navegador. Não começam com "grpp-portal-" para não sumirem quando a pessoa sai.
const chavePrefs = uid => 'grpp-prefs-' + uid;
function lerPrefs(uid) {
  try { return { arquivados: [], removidos: [], fixados: [], ...JSON.parse(localStorage.getItem(chavePrefs(uid)) || '{}') }; }
  catch { return { arquivados: [], removidos: [], fixados: [] }; }
}
function gravarPrefs(uid, p) { try { localStorage.setItem(chavePrefs(uid), JSON.stringify(p)); } catch { } }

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
