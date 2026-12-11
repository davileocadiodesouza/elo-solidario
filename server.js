// Elo Solidário - back-end sem dependências externas (Node 22.5+: http, crypto, node:sqlite)
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const SECRET = process.env.JWT_SECRET || 'troque-este-segredo';
const db = new DatabaseSync(process.env.DB_FILE || path.join(__dirname, 'elo.db'));

// ---------- BANCO DE DADOS ----------
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS usuarios(id INTEGER PRIMARY KEY, nome TEXT NOT NULL, email TEXT UNIQUE NOT NULL, senha TEXT NOT NULL, papel TEXT NOT NULL DEFAULT 'voluntario');
CREATE TABLE IF NOT EXISTS campanhas(id INTEGER PRIMARY KEY, titulo TEXT NOT NULL, descricao TEXT, meta REAL NOT NULL CHECK(meta>0), status TEXT NOT NULL DEFAULT 'ativa');
CREATE TABLE IF NOT EXISTS doacoes(id INTEGER PRIMARY KEY, campanha_id INTEGER NOT NULL REFERENCES campanhas(id) ON DELETE CASCADE, doador TEXT NOT NULL, tipo TEXT NOT NULL, valor REAL NOT NULL CHECK(valor>0), data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS voluntarios(id INTEGER PRIMARY KEY, nome TEXT NOT NULL, email TEXT UNIQUE NOT NULL, telefone TEXT, habilidades TEXT);
CREATE TABLE IF NOT EXISTS inscricoes(campanha_id INTEGER REFERENCES campanhas(id) ON DELETE CASCADE, voluntario_id INTEGER REFERENCES voluntarios(id) ON DELETE CASCADE, PRIMARY KEY(campanha_id, voluntario_id));
CREATE TABLE IF NOT EXISTS atividades(id INTEGER PRIMARY KEY, campanha_id INTEGER NOT NULL REFERENCES campanhas(id) ON DELETE CASCADE, titulo TEXT NOT NULL, local TEXT, data TEXT NOT NULL, vagas INTEGER NOT NULL CHECK(vagas>0));
CREATE TABLE IF NOT EXISTS atividade_inscricoes(atividade_id INTEGER REFERENCES atividades(id) ON DELETE CASCADE, voluntario_id INTEGER REFERENCES voluntarios(id) ON DELETE CASCADE, PRIMARY KEY(atividade_id, voluntario_id));`);

// ---------- AUTENTICAÇÃO (scrypt + JWT HS256) ----------
const b64 = o => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');
const sig = d => crypto.createHmac('sha256', SECRET).update(d).digest('base64url');
const sign = p => { const d = b64({ alg: 'HS256', typ: 'JWT' }) + '.' + b64({ ...p, exp: Date.now() + 8 * 3600e3 }); return d + '.' + sig(d); };
function verify(t) {
  const [h, p, s] = (t || '').split('.'); if (!s || sig(h + '.' + p) !== s) return null;
  const pl = JSON.parse(Buffer.from(p, 'base64url')); return pl.exp > Date.now() ? pl : null;
}
const hash = s => { const salt = crypto.randomBytes(16).toString('hex'); return salt + ':' + crypto.scryptSync(s, salt, 32).toString('hex'); };
const check = (s, h) => { const [salt, k] = h.split(':'); return crypto.timingSafeEqual(Buffer.from(k, 'hex'), crypto.scryptSync(s, salt, 32)); };

// ---------- VALIDAÇÃO ----------
const TIPOS = ['dinheiro', 'alimentos', 'roupas', 'outros'];
function val(spec, v, name) {
  const [t, a, b] = spec, opt = t.endsWith('?'), k = t.replace('?', '');
  if (v === undefined || v === null || String(v).trim() === '') return opt ? [null] : [null, `${name} é obrigatório`];
  if (k === 's' || k === 'email') { v = String(v).trim();
    if (k === 'email' && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) return [null, `${name} inválido`];
    if (v.length < (a || 0) || v.length > (b || 500)) return [null, `${name} deve ter entre ${a || 0} e ${b || 500} caracteres`]; return [v]; }
  if (k === 'n') { v = Number(v); return Number.isFinite(v) && v >= a ? [v] : [null, `${name} deve ser um número maior ou igual a ${a}`]; }
  if (k === 'e') return a.includes(v) ? [v] : [null, `${name} deve ser: ${a.join(', ')}`];
  if (k === 'd') return /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(Date.parse(v)) ? [v] : [null, `${name} deve ser uma data AAAA-MM-DD`];
  if (k === 'ref') return db.prepare(`SELECT 1 FROM ${a} WHERE id=?`).get(v) ? [Number(v)] : [null, `${name} não existe`];
}
// ---------- RECURSOS (CRUD genérico) ----------
const R = {
  campanhas: { al: 'c', sel: `SELECT c.*, COALESCE((SELECT SUM(valor) FROM doacoes WHERE campanha_id=c.id),0) arrecadado, (SELECT COUNT(*) FROM inscricoes WHERE campanha_id=c.id) inscritos FROM campanhas c`,
    f: { titulo: ['s', 3, 100], descricao: ['s?', 0, 500], meta: ['n', 0.01], status: ['e', ['ativa', 'encerrada']] }, q: ['titulo'], flt: ['status'] },
  doacoes: { al: 'd', sel: `SELECT d.*, c.titulo campanha FROM doacoes d JOIN campanhas c ON c.id=d.campanha_id`,
    f: { campanha_id: ['ref', 'campanhas'], doador: ['s', 2, 100], tipo: ['e', TIPOS], valor: ['n', 0.01], data: ['d'] }, q: ['doador'], flt: ['campanha_id', 'tipo'] },
  voluntarios: { al: 'v', sel: `SELECT v.* FROM voluntarios v`,
    f: { nome: ['s', 3, 100], email: ['email'], telefone: ['s?', 8, 20], habilidades: ['s?', 0, 200] }, q: ['nome', 'email'], flt: [] },
  atividades: { al: 'a', sel: `SELECT a.*, c.titulo campanha, (SELECT COUNT(*) FROM atividade_inscricoes WHERE atividade_id=a.id) inscritos FROM atividades a JOIN campanhas c ON c.id=a.campanha_id`,
    f: { campanha_id: ['ref', 'campanhas'], titulo: ['s', 3, 100], local: ['s?', 0, 100], data: ['d'], vagas: ['n', 1] }, q: ['titulo', 'local'], flt: ['campanha_id'] },
};
function validar(r, body) {
  const out = {}, erros = [];
  for (const [k, spec] of Object.entries(R[r].f)) { const [v, e] = val(spec, body[k], k); if (e) erros.push(e); out[k] = v; }
  return { out, erros };
}
function listar(r, qs) {
  const c = R[r], where = [], args = [];
  if (qs.get('q')) { where.push('(' + c.q.map(x => `${c.al}.${x} LIKE ?`).join(' OR ') + ')'); c.q.forEach(() => args.push(`%${qs.get('q')}%`)); }
  for (const f of c.flt) if (qs.get(f)) { where.push(`${c.al}.${f}=?`); args.push(qs.get(f)); }
  const W = where.length ? ' WHERE ' + where.join(' AND ') : '';
  const page = Math.max(1, +qs.get('page') || 1), lim = Math.min(50, +qs.get('limit') || 10);
  const total = db.prepare(`SELECT COUNT(*) n FROM (${c.sel}${W})`).get(...args).n;
  const data = db.prepare(`${c.sel}${W} ORDER BY ${c.al}.id DESC LIMIT ? OFFSET ?`).all(...args, lim, (page - 1) * lim);
  return { data, page, pages: Math.ceil(total / lim) || 1, total };
}
const um = (r, id) => db.prepare(`${R[r].sel} WHERE ${R[r].al}.id=?`).get(id);

// ---------- ROTAS ----------
const send = (res, code, obj, type = 'application/json') => { res.writeHead(code, { 'Content-Type': type + '; charset=utf-8', 'X-Content-Type-Options': 'nosniff' }); res.end(type === 'application/json' ? JSON.stringify(obj) : obj); };
const fail = (code, msg) => Object.assign(new Error(msg), { code });

function api(req, body, url) {
  const m = req.method, p = url.pathname.replace('/api/', ''), qs = url.searchParams;
  if (p === 'auth/register' && m === 'POST') {
    const nome = val(['s', 3, 100], body.nome, 'nome'), email = val(['email'], body.email, 'email'), senha = val(['s', 6, 72], body.senha, 'senha');
    const e = [nome[1], email[1], senha[1]].filter(Boolean); if (e.length) throw fail(422, e.join('; '));
    if (db.prepare('SELECT 1 FROM usuarios WHERE email=?').get(email[0])) throw fail(409, 'E-mail já cadastrado');
    db.prepare('INSERT INTO usuarios(nome,email,senha) VALUES(?,?,?)').run(nome[0], email[0], hash(senha[0]));
    db.prepare('INSERT OR IGNORE INTO voluntarios(nome,email) VALUES(?,?)').run(nome[0], email[0]);
    return [201, { ok: true }];
  }
  if (p === 'auth/login' && m === 'POST') {
    const u = db.prepare('SELECT * FROM usuarios WHERE email=?').get(String(body.email || '').trim());
    if (!u || !check(String(body.senha || ''), u.senha)) throw fail(401, 'E-mail ou senha incorretos');
    return [200, { token: sign({ id: u.id, nome: u.nome, email: u.email, papel: u.papel }), nome: u.nome, papel: u.papel }];
  }
  const user = verify((req.headers.authorization || '').replace('Bearer ', '')); if (!user) throw fail(401, 'Faça login para continuar');
  if (p === 'dashboard') {
    const one = s => db.prepare(s).get();
    return [200, { totais: { campanhas: one(`SELECT COUNT(*) n FROM campanhas WHERE status='ativa'`).n, arrecadado: one('SELECT COALESCE(SUM(valor),0) n FROM doacoes').n, doacoes: one('SELECT COUNT(*) n FROM doacoes').n, voluntarios: one('SELECT COUNT(*) n FROM voluntarios').n },
      campanhas: db.prepare(R.campanhas.sel + ' ORDER BY arrecadado DESC LIMIT 6').all(), por_tipo: db.prepare('SELECT tipo, SUM(valor) total FROM doacoes GROUP BY tipo').all(),
      por_mes: db.prepare('SELECT substr(data,1,7) mes, SUM(valor) total FROM doacoes GROUP BY mes ORDER BY mes DESC LIMIT 6').all().reverse(),
      top_doadores: db.prepare('SELECT doador, SUM(valor) total FROM doacoes GROUP BY doador ORDER BY total DESC LIMIT 5').all(),
      atividades: db.prepare(R.atividades.sel + ' WHERE a.data>=date() ORDER BY a.data LIMIT 4').all() }];
  }
  let mt;
  if ((mt = p.match(/^campanhas\/(\d+)\/participar$/)) && m === 'POST') {
    const v = db.prepare('SELECT id FROM voluntarios WHERE email=?').get(user.email); if (!v) throw fail(404, 'Cadastro de voluntário não encontrado');
    if (!um('campanhas', mt[1])) throw fail(404, 'Campanha não encontrada');
    db.prepare('INSERT OR IGNORE INTO inscricoes VALUES(?,?)').run(mt[1], v.id); return [200, { ok: true }];
  }
  if ((mt = p.match(/^atividades\/(\d+)\/participar$/)) && m === 'POST') {
    const v = db.prepare('SELECT id FROM voluntarios WHERE email=?').get(user.email), a = um('atividades', mt[1]);
    if (!v) throw fail(404, 'Cadastro de voluntário não encontrado'); if (!a) throw fail(404, 'Atividade não encontrada');
    if (db.prepare('SELECT 1 FROM atividade_inscricoes WHERE atividade_id=? AND voluntario_id=?').get(a.id, v.id)) throw fail(409, 'Você já está inscrito nesta atividade');
    if (a.inscritos >= a.vagas) throw fail(409, 'Vagas esgotadas');
    db.prepare('INSERT INTO atividade_inscricoes VALUES(?,?)').run(a.id, v.id); return [200, { ok: true }];
  }
  mt = p.match(/^(campanhas|doacoes|voluntarios|atividades)(?:\/(\d+))?$/); if (!mt) throw fail(404, 'Rota não encontrada');
  const [, r, id] = mt;
  if (m === 'GET') { if (!id) return [200, listar(r, qs)]; const x = um(r, id); if (!x) throw fail(404, 'Não encontrado'); return [200, x]; }
  if (user.papel !== 'admin') throw fail(403, 'Apenas administradores podem alterar dados');
  if (m === 'DELETE' && id) { db.prepare(`DELETE FROM ${r} WHERE id=?`).run(id); return [200, { ok: true }]; }
  if ((m === 'POST' && !id) || (m === 'PUT' && id)) {
    if (id && !um(r, id)) throw fail(404, 'Não encontrado');
    const { out, erros } = validar(r, body); if (erros.length) throw fail(422, erros.join('; '));
    const ks = Object.keys(out), vs = ks.map(k => out[k]);
    if (id) { db.prepare(`UPDATE ${r} SET ${ks.map(k => k + '=?').join(',')} WHERE id=?`).run(...vs, id); return [200, um(r, id)]; }
    const info = db.prepare(`INSERT INTO ${r}(${ks}) VALUES(${ks.map(() => '?')})`).run(...vs); return [201, um(r, info.lastInsertRowid)];
  }
  throw fail(405, 'Método não permitido');
}
const MIME = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript' };
http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (!url.pathname.startsWith('/api/')) { // arquivos estáticos (bloqueia path traversal)
    const f = path.join(__dirname, 'public', url.pathname === '/' ? 'index.html' : path.normalize(url.pathname));
    if (!f.startsWith(path.join(__dirname, 'public')) || !fs.existsSync(f)) return send(res, 404, 'Não encontrado', 'text/plain');
    return send(res, 200, fs.readFileSync(f), MIME[path.extname(f)] || 'text/plain');
  }
  let raw = ''; req.on('data', c => { raw += c; if (raw.length > 1e6) req.destroy(); });
  req.on('end', () => {
    try { let body = {}; if (raw) try { body = JSON.parse(raw); } catch { throw fail(400, 'JSON inválido'); }
      const [code, obj] = api(req, body, url); send(res, code, obj);
    } catch (e) { if (!e.code) console.error(e); send(res, e.code || 500, { erro: e.code ? e.message : 'Erro interno' }); }
  });
}).listen(process.env.PORT || 3000, () => {
  if (!db.prepare('SELECT 1 FROM usuarios').get()) { // dados iniciais
    db.prepare('INSERT INTO usuarios(nome,email,senha,papel) VALUES(?,?,?,?)').run('Administrador', 'admin@elo.org', hash('admin123'), 'admin');
    [['Natal sem fome', 'Cestas básicas para 200 famílias', 15000], ['Material escolar', 'Kits para crianças da comunidade', 8000], ['Abrigo de inverno', 'Cobertores e agasalhos', 5000]].forEach(c => db.prepare('INSERT INTO campanhas(titulo,descricao,meta) VALUES(?,?,?)').run(...c));
    [[1, 'Maria Souza', 'dinheiro', 500, '-0 month'], [1, 'Padaria Central', 'alimentos', 1200, '-1 month'], [2, 'João Lima', 'dinheiro', 300, '-2 month'], [3, 'Loja Aurora', 'roupas', 900, '-0 month'], [1, 'Maria Souza', 'dinheiro', 250, '-3 month'], [2, 'Livraria Ágora', 'outros', 700, '-1 month'], [3, 'Carlos Dias', 'dinheiro', 400, '-2 month']].forEach(d => db.prepare("INSERT INTO doacoes(campanha_id,doador,tipo,valor,data) VALUES(?,?,?,?,date('now',?))").run(...d));
    [['Bruna Alves', 'bruna@exemplo.com', '11999990001', 'Logística'], ['Pedro Reis', 'pedro@exemplo.com', '11999990002', 'Cozinha']].forEach(v => db.prepare('INSERT INTO voluntarios(nome,email,telefone,habilidades) VALUES(?,?,?,?)').run(...v));
    [[1, 'Montagem das cestas', 'Salão paroquial', '+7 day', 10], [2, 'Entrega dos kits escolares', 'Escola Municipal', '+14 day', 6], [3, 'Triagem de agasalhos', 'Sede da ONG', '+3 day', 1]].forEach(a => db.prepare("INSERT INTO atividades(campanha_id,titulo,local,data,vagas) VALUES(?,?,?,date('now',?),?)").run(a[0], a[1], a[2], a[3], a[4]));
  }
  console.log('Elo Solidário em http://localhost:' + (process.env.PORT || 3000) + '  (admin@elo.org / admin123)');
});
