// Painel de montagem Stay22 — servidor.
const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const {
  db, DATA_DIR, segredo, ITENS_PADRAO, ETAPAS_PADRAO,
  STATUS_ITEM, STATUS_INSTALACAO, STATUS_ETAPA, FORMAS_PAGAMENTO, TIPOS_ANEXO, MOTIVOS_SUSPENSAO,
} = require('./db');
const U = require('./ui');
const { esc, moeda, data, pill, options, layout } = U;

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
// Endereço oficial: quem abrir o endereço antigo do Railway é levado ao domínio da Stay22.
app.use((req, res, next) => {
  const oficial = process.env.PUBLIC_URL;
  if (oficial && req.path !== '/saude' && /\.up\.railway\.app$/i.test(req.hostname) && ['GET', 'HEAD'].includes(req.method)) {
    return res.redirect(301, oficial.replace(/\/$/, '') + req.originalUrl);
  }
  next();
});
app.use(express.urlencoded({ extended: false, limit: '200kb' }));
app.use('/public', express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
    'Content-Security-Policy': "default-src 'self'; media-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; script-src 'self'; frame-ancestors 'none'",
  });
  next();
});

// ---------- Senhas e sessão ----------
const SEGREDO = segredo();
function hashSenha(senha) {
  const sal = crypto.randomBytes(16).toString('hex');
  return sal + ':' + crypto.scryptSync(senha, sal, 64).toString('hex');
}
function confereSenha(senha, guardado) {
  const [sal, h] = String(guardado).split(':');
  if (!sal || !h) return false;
  const calc = crypto.scryptSync(senha, sal, 64);
  const ref = Buffer.from(h, 'hex');
  return ref.length === calc.length && crypto.timingSafeEqual(ref, calc);
}
function senhaTemporaria() {
  const letras = 'abcdefghjkmnpqrstuvwxyz';
  let s = '';
  for (let i = 0; i < 4; i++) s += letras[crypto.randomInt(letras.length)];
  return 'stay' + s + crypto.randomInt(1000, 9999);
}
function assinar(v) { return crypto.createHmac('sha256', SEGREDO).update(v).digest('base64url'); }
function criarSessao(res, uid) {
  const corpo = Buffer.from(JSON.stringify({ uid, exp: Date.now() + 30 * 86400000 })).toString('base64url');
  res.cookie('s22', corpo + '.' + assinar(corpo), {
    httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 30 * 86400000, path: '/',
  });
}
function lerCookie(req, nome) {
  const c = req.headers.cookie || '';
  for (const parte of c.split(';')) {
    const [k, ...v] = parte.trim().split('=');
    if (k === nome) return v.join('=');
  }
  return null;
}
app.use((req, res, next) => {
  req.usuario = null;
  const v = lerCookie(req, 's22');
  if (v && v.includes('.')) {
    const [corpo, sig] = v.split('.');
    const esperado = assinar(corpo);
    if (sig && sig.length === esperado.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(esperado))) {
      try {
        const s = JSON.parse(Buffer.from(corpo, 'base64url').toString());
        if (s.exp > Date.now()) {
          const u = db.prepare('SELECT * FROM usuarios WHERE id = ? AND ativo = 1').get(s.uid);
          if (u) req.usuario = u;
        }
      } catch (_) { /* sessão inválida */ }
    }
  }
  next();
});

const MSGS = {
  salvo: 'Alterações salvas.', comprado: 'Compra registrada. Obrigado!', revisar: 'Pedido de revisão enviado à Stay22.',
  anexo: 'Arquivo anexado.', senha: 'Senha alterada.', criada: 'Unidade criada.', item: 'Item adicionado.',
  excluido: 'Excluído.', trocar: 'Bem-vindo! Por segurança, crie uma senha sua antes de continuar.',
  enviado: 'Link marcado como enviado.', reembolso: 'Demonstrativo de reembolso criado.', informado: 'Pagamento informado. Obrigado!',
  confirmado: 'Pagamento confirmado.',
};
function aviso(req) { return MSGS[req.query.msg] || ''; }

function pagina(req, res, titulo, corpo, status = 200) {
  // Sem cache: ao voltar pela seta do navegador, a página é recarregada com os dados atuais.
  res.set('Cache-Control', 'no-store');
  res.status(status).type('html').send(layout({ titulo, usuario: req.usuario, corpo, aviso: aviso(req) }));
}
function erro(req, res, status, texto) {
  pagina(req, res, 'Ops', `<section class="cartao"><h1>Ops</h1><p>${esc(texto)}</p><p><a href="/">Voltar</a></p></section>`, status);
}

function exigirLogin(req, res, next) {
  if (!req.usuario) return res.redirect('/entrar?volta=' + encodeURIComponent(req.originalUrl));
  if (req.usuario.trocar_senha && req.method === 'GET' && req.path !== '/conta') return res.redirect('/conta?msg=trocar');
  next();
}
function exigirAdmin(req, res, next) {
  if (!req.usuario || req.usuario.papel !== 'admin') return erro(req, res, 403, 'Acesso restrito à equipe Stay22.');
  next();
}
const ehAdmin = req => req.usuario && req.usuario.papel === 'admin';

function unidadeComAcesso(req, id) {
  const u = db.prepare('SELECT * FROM unidades WHERE id = ?').get(Number(id));
  if (!u) return null;
  if (ehAdmin(req) || u.proprietario_id === req.usuario.id) return u;
  return null;
}
function itemComAcesso(req, id) {
  const it = db.prepare('SELECT * FROM itens WHERE id = ?').get(Number(id));
  if (!it) return null;
  const u = unidadeComAcesso(req, it.unidade_id);
  return u ? { it, u } : null;
}

function registrar(unidadeId, itemId, usuarioId, acao, detalhes) {
  db.prepare('INSERT INTO historico (unidade_id, item_id, usuario_id, acao, detalhes, criado_em) VALUES (?,?,?,?,?,?)')
    .run(unidadeId, itemId || null, usuarioId || null, acao, detalhes || null, U.agora());
}

// Limite simples de tentativas de login.
const tentativas = new Map();
function bloqueado(chave) {
  const t = tentativas.get(chave);
  if (!t) return false;
  if (Date.now() - t.inicio > 15 * 60000) { tentativas.delete(chave); return false; }
  return t.n >= 8;
}
function falhou(chave) {
  const t = tentativas.get(chave) || { n: 0, inicio: Date.now() };
  t.n++; tentativas.set(chave, t);
}

// ---------- Cálculos ----------
// Dias de suspensão (cl. 6.3). Uma suspensão sem fim conta até hoje.
function suspensoes(u) { return db.prepare('SELECT * FROM suspensoes WHERE unidade_id = ? ORDER BY inicio, id').all(u.id); }
function diasSuspensao(sp) { return Math.max(0, U.diasEntre(sp.inicio, sp.fim || U.hoje())); }
// Soma os dias suspensos sem contar duas vezes os períodos que se sobrepõem.
function diasUnidos(lista) {
  const ints = lista.map(sp => [sp.inicio, sp.fim || U.hoje()]).filter(([a, b]) => b > a).sort((x, y) => (x[0] < y[0] ? -1 : 1));
  let total = 0, ini = null, fim = null;
  for (const [a, b] of ints) {
    if (fim === null || a > fim) { if (fim !== null) total += U.diasEntre(ini, fim); ini = a; fim = b; }
    else if (b > fim) fim = b;
  }
  if (fim !== null) total += U.diasEntre(ini, fim);
  return total;
}
function totalSuspenso(u) { return diasUnidos(suspensoes(u)); }
function entregaPrevista(u) { return u.data_assinatura ? U.addDias(u.data_assinatura, u.prazo_dias + totalSuspenso(u)) : null; }
function prazoAprovacao(it) { return it.link_enviado_em ? U.addDiasUteis(U.diaDe(it.link_enviado_em), 3) : null; }

// ---------- Reembolsos ----------
const PIX_CHAVE = process.env.PIX_CHAVE || '62.746.553/0001-45';
const PIX_TIPO = process.env.PIX_TIPO || 'CNPJ';
const PIX_FAVORECIDO = process.env.PIX_FAVORECIDO || 'STAY 22 LTDA';
const ITENS_COMPRADOS = ['Comprado', 'Entregue', 'Concluído'];
function codigoReembolso(u, rb) { return `${u.numero}-${String(rb.numero).padStart(2, '0')}`; }
function statusReembolso(rb) {
  if (rb.status === 'Aguardando pagamento' && rb.vencimento && rb.vencimento < U.hoje()) return 'Vencido';
  return rb.status;
}
function pillReembolso(rb) {
  const st = statusReembolso(rb);
  const cls = { 'Pago': 'verde', 'Pagamento informado': 'azul', 'Vencido': 'vermelho', 'Cancelado': 'riscado', 'Aguardando pagamento': 'laranja' }[st] || 'cinza';
  return `<span class="pill ${cls}">${esc(st)}</span>`;
}
function mensagemReembolso(req, u, rb, itens, prop) {
  const l = [`Olá, ${primeiroNome(prop && prop.nome)}! Tudo bem?`, '',
    `Segue a prestação de contas das compras da montagem da unidade ${u.numero} (demonstrativo nº ${codigoReembolso(u, rb)}):`, ''];
  itens.forEach(i => l.push(`• ${i.nome}: ${moeda(i.valor_pago)}`));
  l.push('', `Total a reembolsar: *${moeda(rb.total)}*`);
  if (rb.vencimento) l.push(`Vencimento: ${data(rb.vencimento)}`);
  l.push('', `PIX (${PIX_TIPO}): ${PIX_CHAVE}`, `Favorecido: ${PIX_FAVORECIDO}`, '',
    'No painel estão as notas fiscais e os comprovantes de cada compra. Depois do PIX, anexe o comprovante por lá:',
    `${baseUrl(req)}/reembolsos/${rb.id}`, '', 'Qualquer dúvida, estou à disposição.', 'Stay22');
  return l.join('\n');
}
function reembolsoComAcesso(req, id) {
  const rb = db.prepare('SELECT * FROM reembolsos WHERE id = ?').get(Number(id));
  if (!rb) return null;
  const u = unidadeComAcesso(req, rb.unidade_id);
  return u ? { rb, u } : null;
}

// Diferença do valor pago em relação ao estimado no material: "+12%" / "−8%".
function difEstimado(i) {
  if (!i.valor_estimado || !i.valor_pago) return '';
  const p = Math.round(((i.valor_pago - i.valor_estimado) / i.valor_estimado) * 100);
  const cls = p > 30 ? 'dif alta' : p > 0 ? 'dif acima' : 'dif abaixo';
  return `<span class="${cls}">${p > 0 ? '+' : p < 0 ? '−' : ''}${Math.abs(p)}%</span>`;
}
function resumo(u) {
  const hoje = U.hoje();
  const itens = db.prepare('SELECT * FROM itens WHERE unidade_id = ? ORDER BY ordem, id').all(u.id);
  const ativos = itens.filter(i => i.status !== 'Cancelado');
  const soma = (l, f) => l.reduce((a, i) => a + (Number(i[f]) || 0), 0);
  const parcelas = db.prepare('SELECT * FROM parcelas WHERE unidade_id = ? ORDER BY ordem, id').all(u.id);
  const r = {
    itens, parcelas,
    total: ativos.length,
    orcado: soma(ativos, 'valor_orcado'),
    estimado: soma(ativos, 'valor_estimado'),
    reembolsos: db.prepare('SELECT * FROM reembolsos WHERE unidade_id = ? ORDER BY id DESC').all(u.id),
    semReembolso: ativos.filter(i => ITENS_COMPRADOS.includes(i.status) && i.valor_pago > 0 && !i.reembolso_id),
    acimaEstimado: ativos.filter(i => i.valor_estimado && i.valor_pago && i.valor_pago > i.valor_estimado * 1.3),
    pago: soma(itens, 'valor_pago'),
    comprados: ativos.filter(i => ['Comprado', 'Entregue', 'Concluído'].includes(i.status)).length,
    concluidos: ativos.filter(i => i.status === 'Concluído').length,
    aguardando: ativos.filter(i => i.status === 'Link enviado'),
    revisar: ativos.filter(i => i.status === 'Revisar'),
    aprovacaoVencida: ativos.filter(i => i.status === 'Link enviado' && prazoAprovacao(i) < hoje),
    atrasadas: ativos.filter(i => i.previsao_entrega && i.previsao_entrega < hoje && !i.entregue_em && ['Comprado'].includes(i.status)),
    instalacoes: ativos.filter(i => ['Pendente', 'Agendada'].includes(i.instalacao)),
    ofertasVencendo: ativos.filter(i => i.status === 'Link enviado' && i.oferta_ate && U.diasEntre(hoje, i.oferta_ate) <= 1 && i.oferta_ate >= hoje),
    pacoteRecebido: parcelas.filter(p => p.pago_em).reduce((a, p) => a + p.valor, 0),
    pacoteTotal: parcelas.reduce((a, p) => a + p.valor, 0),
    parcelasVencidas: parcelas.filter(p => !p.pago_em && p.vencimento && p.vencimento < hoje),
    entrega: entregaPrevista(u),
  };
  r.saldo = u.verba_estimada - r.pago;
  r.teto = u.verba_estimada * 1.3;
  r.progresso = r.total ? Math.round((r.comprados / r.total) * 100) : 0;
  r.diasRestantes = r.entrega ? U.diasEntre(hoje, r.entrega) : null;
  return r;
}

// Pré-visualização "como o proprietário vê": a equipe navega sem poder gravar nada.
const ehPrevia = req => ehAdmin(req) && req.query.visao === 'proprietario';
function previa(html, voltar) {
  html = html.replace(/href="\/(itens|u)\/(\d+)(#[^"]*)?"/g, (m, t, id, hash) => `href="/${t}/${id}?visao=proprietario${hash || ''}"`);
  html = html.replace(/<button(?![^>]*class="link")/g, '<button disabled title="Pré-visualização: nada é gravado"');
  html = html.replace(/<(input|select|textarea)(?![^>]*type="hidden")/g, '<$1 disabled');
  return `<div class="previa">Você está vendo esta página <strong>como o proprietário vê</strong>. Nada pode ser gravado aqui. <a href="${voltar}">Voltar à visão da equipe</a></div>` + html;
}
function baseUrl(req) { return process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`; }
function primeiroNome(n) { return String(n || '').trim().split(/\s+/)[0] || ''; }

// ---------- Primeiro acesso, entrar, sair ----------
function semUsuarios() { return db.prepare('SELECT COUNT(*) n FROM usuarios').get().n === 0; }

app.get('/configurar', (req, res) => {
  if (!semUsuarios()) return res.redirect('/entrar');
  pagina(req, res, 'Primeiro acesso', `
  <section class="cartao estreito">
    <img class="logo-login" src="/public/logo-stay22-marrom.png" alt="Stay22">
    <h1>Primeiro acesso</h1>
    <p class="sub">Crie a conta de administração da Stay22. Esta tela só aparece enquanto não houver nenhuma conta.</p>
    <form method="post" class="form">
      <label>Nome<input name="nome" required></label>
      <label>E-mail<input name="email" type="email" required></label>
      <label>WhatsApp<input name="whatsapp"></label>
      <label>Senha (mínimo 8 caracteres)<input name="senha" type="password" minlength="8" required></label>
      <button>Criar conta</button>
    </form>
  </section>`);
});
app.post('/configurar', (req, res) => {
  if (!semUsuarios()) return res.redirect('/entrar');
  const { nome, email, whatsapp, senha } = req.body;
  if (!nome || !email || !senha || senha.length < 8) return erro(req, res, 400, 'Preencha nome, e-mail e uma senha de pelo menos 8 caracteres.');
  const r = db.prepare('INSERT INTO usuarios (nome, email, whatsapp, senha_hash, papel, criado_em) VALUES (?,?,?,?,?,?)')
    .run(nome.trim(), email.trim(), whatsapp || null, hashSenha(senha), 'admin', U.agora());
  criarSessao(res, Number(r.lastInsertRowid));
  res.redirect('/');
});

app.get('/entrar', (req, res) => {
  if (semUsuarios()) return res.redirect('/configurar');
  if (req.usuario) return res.redirect('/');
  const falha = req.query.erro ? '<p class="erro">E-mail ou senha incorretos.</p>' : '';
  const trava = req.query.trava ? '<p class="erro">Muitas tentativas. Aguarde 15 minutos e tente de novo.</p>' : '';
  pagina(req, res, 'Entrar', `
  <section class="login">
    <div class="login-foto">
      <img src="/public/logo-stay22-branca.png" alt="Stay22" class="login-logo">
      <p>Acompanhe a montagem da sua unidade, item por item: compras, entregas e instalações.</p>
    </div>
    <div class="login-form">
      <h1>Painel de montagem</h1>
      <p class="sub">Entre com o e-mail e a senha que a Stay22 enviou para você.</p>
      ${falha}${trava}
      <form method="post" class="form">
        <input type="hidden" name="volta" value="${esc(req.query.volta || '/')}">
        <label>E-mail<input name="email" type="email" autocomplete="username" required></label>
        <label>Senha<input name="senha" type="password" autocomplete="current-password" required></label>
        <button class="grande">Entrar</button>
      </form>
      <p class="nota"><a href="/como-usar">Como usar o painel (vídeo)</a></p>
      <p class="nota">Esqueceu a senha? Fale com a Stay22 pelo WhatsApp (35) 98846-4111.</p>
    </div>
  </section>`);
});
app.post('/entrar', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const chave = req.ip + '|' + email;
  if (bloqueado(chave)) return res.redirect('/entrar?trava=1');
  const u = db.prepare('SELECT * FROM usuarios WHERE email = ? AND ativo = 1').get(email);
  if (!u || !confereSenha(String(req.body.senha || ''), u.senha_hash)) { falhou(chave); return res.redirect('/entrar?erro=1'); }
  tentativas.delete(chave);
  criarSessao(res, u.id);
  let volta = String(req.body.volta || '/');
  if (!volta.startsWith('/') || volta.startsWith('//')) volta = '/';
  res.redirect(volta);
});
app.post('/sair', (req, res) => { res.clearCookie('s22', { path: '/' }); res.redirect('/entrar'); });

// Vídeo "Como usar o painel" (aberto, sem login).
app.get('/como-usar', (req, res) => {
  pagina(req, res, 'Como usar o painel', `
  <section class="cartao tutorial">
    <h1>Como usar o painel</h1>
    <p class="sub">Um passo a passo de pouco mais de um minuto: entrar, comprar os itens, registrar a compra e acompanhar a montagem.</p>
    <video controls playsinline preload="metadata" poster="/public/tutorial-capa.jpg"><source src="/public/tutorial.mp4" type="video/mp4"></video>
    <p><a class="botao" href="/entrar">Entrar no painel</a></p>
  </section>`);
});

app.get('/saude', (req, res) => res.type('text').send('ok'));

// ---------- Minha conta ----------
app.get('/conta', exigirLogin, (req, res) => {
  const u = req.usuario;
  pagina(req, res, 'Minha conta', `
  <section class="cartao estreito">
    <h1>Minha conta</h1>
    <p class="sub">${esc(u.nome)} · ${esc(u.email)}</p>
    ${req.query.erro ? '<p class="erro">Confira a senha atual e se as duas senhas novas são iguais (mínimo 8 caracteres).</p>' : ''}
    <form method="post" action="/conta/senha" class="form">
      <label>Senha atual<input name="atual" type="password" autocomplete="current-password" required></label>
      <label>Nova senha (mínimo 8 caracteres)<input name="nova" type="password" minlength="8" autocomplete="new-password" required></label>
      <label>Repita a nova senha<input name="nova2" type="password" minlength="8" autocomplete="new-password" required></label>
      <button>Salvar nova senha</button>
    </form>
  </section>`);
});
app.post('/conta/senha', exigirLogin, (req, res) => {
  const { atual, nova, nova2 } = req.body;
  if (!confereSenha(String(atual || ''), req.usuario.senha_hash) || !nova || nova.length < 8 || nova !== nova2) return res.redirect('/conta?erro=1');
  db.prepare('UPDATE usuarios SET senha_hash = ?, trocar_senha = 0 WHERE id = ?').run(hashSenha(nova), req.usuario.id);
  res.redirect('/?msg=senha');
});

// ---------- Início ----------
app.get('/', exigirLogin, (req, res) => {
  if (!ehAdmin(req)) {
    const us = db.prepare('SELECT * FROM unidades WHERE proprietario_id = ? ORDER BY numero').all(req.usuario.id);
    if (us.length === 1) return res.redirect('/u/' + us[0].id + (req.query.msg ? '?msg=' + encodeURIComponent(req.query.msg) : ''));
    return pagina(req, res, 'Minhas unidades', `
      <section class="cabecalho"><h1>Olá, ${esc(primeiroNome(req.usuario.nome))}</h1></section>
      <section class="cartao">${us.length ? us.map(u => `<a class="linha-link" href="/u/${u.id}">Unidade ${esc(u.numero)} · ${esc(u.edificio)}</a>`).join('') : '<p>Nenhuma unidade vinculada à sua conta ainda.</p>'}</section>`);
  }
  painelGeral(req, res);
});

function painelGeral(req, res) {
  const unidades = db.prepare(`SELECT u.*, p.nome AS prop_nome FROM unidades u LEFT JOIN usuarios p ON p.id = u.proprietario_id ORDER BY u.edificio, u.numero`).all();
  const linhas = [];
  const alertas = [];
  for (const u of unidades) {
    const r = resumo(u);
    linhas.push(`<tr>
      <td><a href="/u/${u.id}"><strong>${esc(u.numero)}</strong></a><div class="mini">${esc(u.edificio)}</div></td>
      <td>${esc(u.prop_nome || '—')}</td>
      <td><div class="barra"><span style="width:${r.progresso}%"></span></div><div class="mini">${r.comprados}/${r.total} comprados · ${r.concluidos} concluídos</div></td>
      <td class="num">${moeda(r.pago)}<div class="mini">de ${moeda(u.verba_estimada)}</div></td>
      <td>${r.entrega ? data(r.entrega) : '—'}<div class="mini">${r.diasRestantes === null ? '' : r.diasRestantes >= 0 ? r.diasRestantes + ' dias' : Math.abs(r.diasRestantes) + ' dias de atraso'}</div></td>
      <td>${pill(u.status)}</td>
    </tr>`);
    const tag = `<a href="/u/${u.id}">Unidade ${esc(u.numero)}</a>`;
    r.aprovacaoVencida.forEach(i => alertas.push(`${tag}: <a href="/itens/${i.id}">${esc(i.nome)}</a>, link enviado em ${data(i.link_enviado_em)} e sem compra registrada (prazo de 3 dias úteis vencido)`));
    r.ofertasVencendo.forEach(i => alertas.push(`${tag}: <a href="/itens/${i.id}">${esc(i.nome)}</a>, oferta vale até ${data(i.oferta_ate)}`));
    r.revisar.forEach(i => alertas.push(`${tag}: <a href="/itens/${i.id}">${esc(i.nome)}</a>, proprietário pediu outra opção`));
    r.atrasadas.forEach(i => alertas.push(`${tag}: <a href="/itens/${i.id}">${esc(i.nome)}</a>, entrega prevista para ${data(i.previsao_entrega)} ainda não chegou`));
    r.parcelasVencidas.forEach(p => alertas.push(`${tag}: parcela "${esc(p.descricao)}" do Pacote Stay22 venceu em ${data(p.vencimento)}`));
    if (r.pago > r.teto) alertas.push(`${tag}: compras passaram de 30% acima da verba estimada; precisa de aprovação por escrito`);
  }
  pagina(req, res, 'Unidades', `
  <section class="cabecalho">
    <div><h1>Montagem das unidades</h1><p class="sub">${unidades.length} unidade(s) em acompanhamento</p></div>
    <div class="acoes"><a class="botao" href="/unidades/nova">+ Nova unidade</a><a class="botao claro" href="/proprietarios">Proprietários</a></div>
  </section>
  <section class="cartao ${alertas.length ? 'alerta' : ''}">
    <h2>Pendências</h2>
    ${alertas.length ? `<ul class="lista-alertas">${alertas.map(a => `<li>${a}</li>`).join('')}</ul>` : '<p class="mini">Nenhuma pendência no momento.</p>'}
  </section>
  <section class="cartao">
    <h2>Unidades</h2>
    ${unidades.length ? `<div class="tabela-rolagem"><table class="tabela"><thead><tr><th>Unidade</th><th>Proprietário</th><th>Compras</th><th>Pago</th><th>Entrega</th><th>Status</th></tr></thead><tbody>${linhas.join('')}</tbody></table></div>` : '<p>Nenhuma unidade cadastrada. <a href="/unidades/nova">Cadastrar a primeira</a>.</p>'}
  </section>`);
}

// ---------- Proprietários (equipe) ----------
app.get('/proprietarios', exigirLogin, exigirAdmin, (req, res) => {
  const us = db.prepare(`SELECT u.*, (SELECT group_concat(numero, ', ') FROM unidades WHERE proprietario_id = u.id) AS unidades FROM usuarios u ORDER BY papel DESC, nome`).all();
  pagina(req, res, 'Proprietários', `
  <section class="cabecalho"><div><h1>Proprietários e equipe</h1><p class="sub">Quem pode entrar no painel</p></div></section>
  <section class="cartao">
    <div class="tabela-rolagem"><table class="tabela"><thead><tr><th>Nome</th><th>E-mail (login)</th><th>WhatsApp</th><th>Unidades</th><th>Perfil</th><th></th></tr></thead><tbody>
    ${us.map(u => `<tr class="${u.ativo ? '' : 'inativo'}">
      <td>${esc(u.nome)}</td><td>${esc(u.email)}</td><td>${esc(u.whatsapp || '')}</td><td>${esc(u.unidades || '—')}</td>
      <td>${u.papel === 'admin' ? 'Equipe Stay22' : 'Proprietário'}${u.ativo ? '' : ' · desativado'}</td>
      <td class="acoes-linha"><a href="/proprietarios/${u.id}">Editar</a>${u.id === req.usuario.id ? '' : `
        <form method="post" action="/proprietarios/${u.id}/senha"><button class="link">Gerar nova senha</button></form>
        <form method="post" action="/proprietarios/${u.id}/ativo"><button class="link">${u.ativo ? 'Desativar' : 'Reativar'}</button></form>`}
      </td></tr>`).join('')}
    </tbody></table></div>
  </section>
  <section class="cartao estreito-esq">
    <h2>Cadastrar acesso</h2>
    <form method="post" action="/proprietarios" class="form grade2">
      <label>Nome completo<input name="nome" required></label>
      <label>E-mail (será o login)<input name="email" type="email" required></label>
      <label>WhatsApp (com DDD)<input name="whatsapp" placeholder="(13) 99999-9999"></label>
      <label>Perfil<select name="papel"><option value="proprietario">Proprietário</option><option value="admin">Equipe Stay22</option></select></label>
      <button>Cadastrar e gerar senha</button>
    </form>
  </section>`);
});

function telaCredenciais(req, res, u, senha) {
  const msg = `Olá, ${primeiroNome(u.nome)}! Tudo bem?\n\nCriei seu acesso ao painel de montagem da Stay22. Por lá você acompanha cada item da sua unidade: orçamentos, links de compra, entregas e instalações.\n\nAcesse: ${baseUrl(req)}/entrar\nLogin: ${u.email}\nSenha provisória: ${senha}\n\nNo primeiro acesso o painel pede para você criar uma senha sua.\n\nVídeo de 1 minuto mostrando como usar: ${baseUrl(req)}/como-usar\n\nQualquer dúvida, estou à disposição.\nStay22`;
  const wa = `https://wa.me/${U.waNumero(u.whatsapp)}?text=${encodeURIComponent(msg)}`;
  pagina(req, res, 'Acesso criado', `
  <section class="cartao estreito">
    <h1>Acesso de ${esc(u.nome)}</h1>
    <p class="sub">A senha provisória aparece só agora. Envie ao proprietário e feche esta tela.</p>
    <dl class="dados"><dt>Login</dt><dd>${esc(u.email)}</dd><dt>Senha provisória</dt><dd><code>${esc(senha)}</code></dd></dl>
    <a class="botao whatsapp" href="${esc(wa)}" target="_blank" rel="noopener">Enviar acesso pelo WhatsApp</a>
    <p><a href="/proprietarios">Voltar para a lista</a></p>
  </section>`);
}
app.post('/proprietarios', exigirLogin, exigirAdmin, (req, res) => {
  const { nome, email, whatsapp, papel } = req.body;
  if (!nome || !email) return erro(req, res, 400, 'Informe nome e e-mail.');
  if (db.prepare('SELECT 1 FROM usuarios WHERE email = ?').get(email.trim())) return erro(req, res, 400, 'Já existe um acesso com esse e-mail.');
  const senha = senhaTemporaria();
  const r = db.prepare('INSERT INTO usuarios (nome, email, whatsapp, senha_hash, papel, trocar_senha, criado_em) VALUES (?,?,?,?,?,1,?)')
    .run(nome.trim(), email.trim().toLowerCase(), whatsapp || null, hashSenha(senha), papel === 'admin' ? 'admin' : 'proprietario', U.agora());
  telaCredenciais(req, res, db.prepare('SELECT * FROM usuarios WHERE id = ?').get(Number(r.lastInsertRowid)), senha);
});
app.get('/proprietarios/:id', exigirLogin, exigirAdmin, (req, res) => {
  const u = db.prepare('SELECT * FROM usuarios WHERE id = ?').get(Number(req.params.id));
  if (!u) return erro(req, res, 404, 'Acesso não encontrado.');
  const unidadesDele = db.prepare('SELECT numero FROM unidades WHERE proprietario_id = ?').all(u.id);
  pagina(req, res, 'Editar acesso', `
  <p class="trilha"><a href="/proprietarios">← Proprietários</a></p>
  <section class="cartao estreito-esq">
    <h1>${esc(u.nome)}</h1>
    <p class="sub">A senha não muda. Se trocar o e-mail, o login passa a ser o novo e-mail.</p>
    ${req.query.erro ? '<p class="erro">Já existe outro acesso com esse e-mail.</p>' : ''}
    <form method="post" action="/proprietarios/${u.id}/editar" class="form grade2">
      <label>Nome completo<input name="nome" value="${esc(u.nome)}" required></label>
      <label>E-mail (login)<input name="email" type="email" value="${esc(u.email)}" required></label>
      <label>WhatsApp (com DDD)<input name="whatsapp" value="${esc(u.whatsapp || '')}"></label>
      <button>Salvar</button>
    </form>
    ${u.id === req.usuario.id ? '' : `<details class="perigo"><summary>Excluir este acesso</summary>
      ${unidadesDele.length ? `<p class="mini">Não dá para excluir: ${esc(u.nome)} está vinculado à(s) unidade(s) ${esc(unidadesDele.map(x => x.numero).join(', '))}. Troque o proprietário dessas unidades em "Dados da unidade" ou use "Desativar" na lista.</p>` : `
      <p class="mini">Remove o cadastro e o login. O histórico das unidades continua guardado.</p>
      <form method="post" action="/proprietarios/${u.id}/excluir" class="inline"><label class="check"><input type="checkbox" name="confirmo" required> Confirmo a exclusão de ${esc(u.nome)}</label><button class="vermelho pequeno">Excluir</button></form>`}
    </details>`}
  </section>`);
});
app.post('/proprietarios/:id/excluir', exigirLogin, exigirAdmin, (req, res) => {
  const u = db.prepare('SELECT * FROM usuarios WHERE id = ?').get(Number(req.params.id));
  if (!u || u.id === req.usuario.id || !req.body.confirmo) return res.redirect('/proprietarios');
  if (db.prepare('SELECT 1 FROM unidades WHERE proprietario_id = ?').get(u.id)) return erro(req, res, 400, 'Este proprietário está vinculado a uma unidade. Troque o proprietário da unidade antes de excluir.');
  db.exec('BEGIN');
  try {
    db.prepare('UPDATE anexos SET enviado_por = NULL WHERE enviado_por = ?').run(u.id);
    db.prepare('DELETE FROM usuarios WHERE id = ?').run(u.id);
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  console.log(`Acesso ${u.id} (${u.email}) excluído por usuário ${req.usuario.id}`);
  res.redirect('/proprietarios?msg=excluido');
});
app.post('/proprietarios/:id/editar', exigirLogin, exigirAdmin, (req, res) => {
  const u = db.prepare('SELECT * FROM usuarios WHERE id = ?').get(Number(req.params.id));
  if (!u) return erro(req, res, 404, 'Acesso não encontrado.');
  const email = String(req.body.email || '').trim().toLowerCase();
  const nome = String(req.body.nome || '').trim();
  if (!email || !nome) return res.redirect('/proprietarios/' + u.id);
  if (db.prepare('SELECT 1 FROM usuarios WHERE email = ? AND id <> ?').get(email, u.id)) return res.redirect('/proprietarios/' + u.id + '?erro=1');
  db.prepare('UPDATE usuarios SET nome = ?, email = ?, whatsapp = ? WHERE id = ?').run(nome, email, req.body.whatsapp || null, u.id);
  if (email !== u.email.toLowerCase()) {
    for (const un of db.prepare('SELECT id FROM unidades WHERE proprietario_id = ?').all(u.id)) registrar(un.id, null, req.usuario.id, 'Login do proprietário alterado', `${u.email} → ${email}`);
  }
  res.redirect('/proprietarios?msg=salvo');
});
app.post('/proprietarios/:id/senha', exigirLogin, exigirAdmin, (req, res) => {
  const u = db.prepare('SELECT * FROM usuarios WHERE id = ?').get(Number(req.params.id));
  if (!u) return erro(req, res, 404, 'Acesso não encontrado.');
  const senha = senhaTemporaria();
  db.prepare('UPDATE usuarios SET senha_hash = ?, trocar_senha = 1 WHERE id = ?').run(hashSenha(senha), u.id);
  telaCredenciais(req, res, u, senha);
});
app.post('/proprietarios/:id/ativo', exigirLogin, exigirAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (id !== req.usuario.id) db.prepare('UPDATE usuarios SET ativo = 1 - ativo WHERE id = ?').run(id);
  res.redirect('/proprietarios');
});

// ---------- Unidades ----------
const PARCELAS_PADRAO = 'Entrada; 0; 3000\n1ª parcela; 30; 3000\n2ª parcela; 60; 3000\n3ª parcela; 90; 2500';

function formUnidade(u, props, nova) {
  return `
  <label>Unidade<input name="numero" value="${esc(u.numero || '')}" required></label>
  <label>Edifício<input name="edificio" value="${esc(u.edificio || 'Edifício Athenas')}"></label>
  <label>Proprietário<select name="proprietario_id"><option value="">—</option>${props.map(p => `<option value="${p.id}"${p.id === u.proprietario_id ? ' selected' : ''}>${esc(p.nome)}</option>`).join('')}</select></label>
  <label>Área privativa<input name="area" value="${esc(u.area || '')}" placeholder="39,88 m²"></label>
  <label>Assinatura do contrato<input name="data_assinatura" type="date" value="${esc(u.data_assinatura || '')}"></label>
  <label>Prazo de implantação (dias corridos, conforme contrato)<input name="prazo_dias" type="number" min="1" required value="${esc(u.prazo_dias || '')}"></label>
  <label>Verba de compras estimada (R$)<input name="verba_estimada" value="${u.verba_estimada ? esc(String(u.verba_estimada).replace('.', ',')) : ''}" placeholder="21.243,06"></label>
  <label>Status da unidade<select name="status">${options(['Em montagem', 'Entregue ao proprietário', 'Pausada'], u.status || 'Em montagem')}</select></label>
  <label class="largo">Endereço de entrega das compras<input name="endereco_entrega" value="${esc(u.endereco_entrega || '')}" placeholder="Via Othon de Carvalho, 96, apto 802 – São Lourenço/MG – CEP 37470-000"></label>
  ${nova ? `<label class="largo">Parcelas do Pacote Stay22 (uma por linha: descrição; dias após a assinatura; valor)<textarea name="parcelas" rows="4">${PARCELAS_PADRAO}</textarea></label>
  <label class="check"><input type="checkbox" name="itens_padrao" checked> Criar os itens do Anexo I (38 itens)</label>
  <label class="check"><input type="checkbox" name="etapas_padrao" checked> Criar o cronograma padrão</label>` : ''}
  <label class="largo">Observações internas (só a equipe vê)<textarea name="obs_interna" rows="2">${esc(u.obs_interna || '')}</textarea></label>`;
}
function lerUnidade(b) {
  return {
    numero: String(b.numero || '').trim(), edificio: String(b.edificio || 'Edifício Athenas').trim(),
    proprietario_id: b.proprietario_id ? Number(b.proprietario_id) : null, area: b.area || null,
    data_assinatura: U.lerData(b.data_assinatura), prazo_dias: Number(b.prazo_dias) || 90,
    verba_estimada: U.lerMoeda(b.verba_estimada) || 0, status: b.status || 'Em montagem',
    endereco_entrega: b.endereco_entrega || null, obs_interna: b.obs_interna || null,
  };
}
const proprietarios = () => db.prepare("SELECT id, nome FROM usuarios WHERE papel = 'proprietario' AND ativo = 1 ORDER BY nome").all();

app.get('/unidades/nova', exigirLogin, exigirAdmin, (req, res) => {
  pagina(req, res, 'Nova unidade', `
  <section class="cabecalho"><div><h1>Nova unidade</h1><p class="sub">Cadastre o proprietário antes em <a href="/proprietarios">Proprietários</a>.</p></div></section>
  <section class="cartao"><form method="post" action="/unidades" class="form grade2">${formUnidade({}, proprietarios(), true)}<button>Criar unidade</button></form></section>`);
});
app.post('/unidades', exigirLogin, exigirAdmin, (req, res) => {
  const d = lerUnidade(req.body);
  if (!d.numero) return erro(req, res, 400, 'Informe o número da unidade.');
  const parcelas = String(req.body.parcelas || '').split('\n').map(l => l.split(';').map(s => s.trim())).filter(p => p[0] && p[2]);
  const pacote = parcelas.reduce((a, p) => a + (U.lerMoeda(p[2]) || 0), 0);
  db.exec('BEGIN');
  try {
    const r = db.prepare(`INSERT INTO unidades (numero, edificio, proprietario_id, area, data_assinatura, prazo_dias, verba_estimada, pacote_valor, status, endereco_entrega, obs_interna, criado_em)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`).run(d.numero, d.edificio, d.proprietario_id, d.area, d.data_assinatura, d.prazo_dias, d.verba_estimada, pacote, d.status, d.endereco_entrega, d.obs_interna, U.agora());
    const uid = Number(r.lastInsertRowid);
    parcelas.forEach((p, i) => db.prepare('INSERT INTO parcelas (unidade_id, ordem, descricao, vencimento, valor) VALUES (?,?,?,?,?)')
      .run(uid, i, p[0], d.data_assinatura && p[1] !== '' ? U.addDias(d.data_assinatura, Number(p[1]) || 0) : null, U.lerMoeda(p[2]) || 0));
    if (req.body.itens_padrao) ITENS_PADRAO.forEach((x, i) => db.prepare('INSERT INTO itens (unidade_id, ordem, categoria, nome, qtd, instalacao, atualizado_em) VALUES (?,?,?,?,?,?,?)').run(uid, i, x[0], x[1], x[2], x[3], U.agora()));
    if (req.body.etapas_padrao) ETAPAS_PADRAO.forEach((x, i) => {
      const prazo = !d.data_assinatura || x[2] === null ? null : x[2] === 'P' ? U.addDias(d.data_assinatura, d.prazo_dias) : U.addDias(d.data_assinatura, x[2]);
      db.prepare('INSERT INTO etapas (unidade_id, ordem, nome, responsavel, prazo) VALUES (?,?,?,?,?)').run(uid, i, x[0], x[1], prazo);
    });
    registrar(uid, null, req.usuario.id, 'Unidade criada', `Unidade ${d.numero}`);
    db.exec('COMMIT');
    res.redirect('/u/' + uid + '?msg=criada');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
});

app.post('/u/:id/config', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const d = lerUnidade(req.body);
  const entregaAntes = entregaPrevista(u);
  db.prepare(`UPDATE unidades SET numero=?, edificio=?, proprietario_id=?, area=?, data_assinatura=?, prazo_dias=?, verba_estimada=?, status=?, endereco_entrega=?, obs_interna=? WHERE id=?`)
    .run(d.numero || u.numero, d.edificio, d.proprietario_id, d.area, d.data_assinatura, d.prazo_dias, d.verba_estimada, d.status, d.endereco_entrega, d.obs_interna, u.id);
  const mud = [];
  if (u.prazo_dias !== d.prazo_dias) mud.push(`prazo ${u.prazo_dias} → ${d.prazo_dias} dias`);
  if (u.data_assinatura !== d.data_assinatura) mud.push(`assinatura ${data(u.data_assinatura)} → ${data(d.data_assinatura)}`);
  if (u.verba_estimada !== d.verba_estimada) mud.push(`verba ${moeda(u.verba_estimada)} → ${moeda(d.verba_estimada)}`);
  atualizarEtapasDeEntrega(db.prepare('SELECT * FROM unidades WHERE id = ?').get(u.id), entregaAntes);
  registrar(u.id, null, req.usuario.id, 'Dados da unidade alterados', mud.join('; ') || null);
  res.redirect('/u/' + u.id + '?msg=salvo#config');
});

app.get('/u/:id', exigirLogin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const verPrevia = ehPrevia(req);
  const admin = ehAdmin(req) && !verPrevia;
  const r = resumo(u);
  const prop = u.proprietario_id ? db.prepare('SELECT * FROM usuarios WHERE id = ?').get(u.proprietario_id) : null;
  const filtro = STATUS_ITEM.includes(req.query.status) ? req.query.status : null;
  const etapas = db.prepare('SELECT * FROM etapas WHERE unidade_id = ? ORDER BY ordem, id').all(u.id);
  const anexos = db.prepare('SELECT a.*, i.nome AS item_nome FROM anexos a LEFT JOIN itens i ON i.id = a.item_id WHERE a.unidade_id = ? ORDER BY a.id DESC').all(u.id);
  const hist = db.prepare(`SELECT h.*, us.nome AS quem, i.nome AS item_nome FROM historico h LEFT JOIN usuarios us ON us.id = h.usuario_id LEFT JOIN itens i ON i.id = h.item_id WHERE h.unidade_id = ? ${admin ? '' : "AND h.acao NOT LIKE 'Prazo suspenso%' AND h.acao NOT LIKE 'Suspensão do prazo%' AND h.acao NOT LIKE 'Dados da unidade%' AND h.acao NOT LIKE 'Login do proprietário%'"} ORDER BY h.id DESC LIMIT 60`).all(u.id);
  const hoje = U.hoje();
  const susp = suspensoes(u);
  const totalSusp = diasUnidos(susp);

  const kpis = `
  <section class="kpis">
    <div><span>Verba estimada</span><strong>${moeda(u.verba_estimada)}</strong>${r.estimado ? `<span class="mini">itens estimados somam ${moeda(r.estimado)}</span>` : ''}</div>
    <div><span>Já comprado</span><strong>${moeda(r.pago)}</strong></div>
    <div><span>Saldo da verba</span><strong>${moeda(r.saldo)}</strong></div>
    <div><span>Itens comprados</span><strong>${r.comprados}/${r.total}</strong><div class="barra"><span style="width:${r.progresso}%"></span></div></div>
  </section>`;

  const alertas = [];
  if (admin) {
    r.aprovacaoVencida.forEach(i => alertas.push(`<a href="/itens/${i.id}">${esc(i.nome)}</a>: link enviado em ${data(i.link_enviado_em)}, prazo de aprovação venceu em ${data(prazoAprovacao(i))}`));
    r.revisar.forEach(i => alertas.push(`<a href="/itens/${i.id}">${esc(i.nome)}</a>: proprietário pediu outra opção`));
  }
  r.ofertasVencendo.forEach(i => alertas.push(`<a href="/itens/${i.id}">${esc(i.nome)}</a>: preço da oferta vale até ${data(i.oferta_ate)}`));
  r.atrasadas.forEach(i => alertas.push(`<a href="/itens/${i.id}">${esc(i.nome)}</a>: entrega prevista para ${data(i.previsao_entrega)} ainda não chegou`));
  r.parcelasVencidas.forEach(p => alertas.push(`Parcela "${esc(p.descricao)}" do Pacote Stay22 venceu em ${data(p.vencimento)}`));
  if (r.pago > r.teto) alertas.push('Compras passaram de 30% acima da verba estimada (cl. 5.2): precisa de aprovação por escrito.');
  r.reembolsos.filter(rb => statusReembolso(rb) === 'Vencido').forEach(rb => alertas.push(`<a href="/reembolsos/${rb.id}">Reembolso nº ${esc(codigoReembolso(u, rb))}</a> de ${moeda(rb.total)} venceu em ${data(rb.vencimento)}`));
  if (admin) r.reembolsos.filter(rb => rb.status === 'Pagamento informado').forEach(rb => alertas.push(`<a href="/reembolsos/${rb.id}">Reembolso nº ${esc(codigoReembolso(u, rb))}</a>: proprietário informou o pagamento, confira e confirme`));
  if (admin) r.acimaEstimado.forEach(i => alertas.push(`<a href="/itens/${i.id}">${esc(i.nome)}</a>: pago ${moeda(i.valor_pago)}, mais de 30% acima do estimado (${moeda(i.valor_estimado)})`));

  const aguardando = r.aguardando.length ? `
  <section class="cartao destaque">
    <h2>${admin ? 'Aguardando compra do proprietário' : 'Aguardando a sua compra'} <span class="contador">${r.aguardando.length}</span></h2>
    <div class="cards">${r.aguardando.map(i => `
      <a class="card-item" href="/itens/${i.id}">
        <span class="mini">${esc(i.categoria)}</span>
        <strong>${esc(i.nome)}</strong>
        <span>${esc(i.loja || '')} · ${moeda(i.valor_orcado)}</span>
        ${i.cupom ? `<span class="mini">Cupom <strong class="cupom-mini">${esc(i.cupom)}</strong></span>` : ''}
        ${i.oferta_ate ? (i.oferta_ate < hoje ? `<span class="mini">Oferta venceu em ${data(i.oferta_ate)}</span>` : `<span class="mini oferta">Oferta até ${data(i.oferta_ate)}</span>`) : ''}
        <span class="mini">Enviado em ${data(i.link_enviado_em)}</span>
      </a>`).join('')}</div>
  </section>` : '';

  const visiveis = filtro ? r.itens.filter(i => i.status === filtro) : r.itens;
  const cats = [...new Set(visiveis.map(i => i.categoria))];
  const contagem = s => r.itens.filter(i => i.status === s).length;
  const chips = `<div class="chips"><a href="/u/${u.id}#itens" class="${filtro ? '' : 'ativo'}">Todos (${r.itens.length})</a>${STATUS_ITEM.filter(s => contagem(s)).map(s => `<a href="/u/${u.id}?status=${encodeURIComponent(s)}#itens" class="${filtro === s ? 'ativo' : ''}">${esc(s)} (${contagem(s)})</a>`).join('')}</div>`;
  const listaItens = cats.map(c => `
    <h3>${esc(c)}</h3>
    <div class="itens">${visiveis.filter(i => i.categoria === c).map(i => `
      <a class="item ${i.status === 'Cancelado' ? 'cancelado' : ''}" href="/itens/${i.id}">
        <span class="nome">${esc(i.nome)}${i.qtd && i.qtd !== '1' ? ` <em>× ${esc(i.qtd)}</em>` : ''}${i.voltagem ? ` <em>· ${esc(i.voltagem)}</em>` : ''}</span>
        <span class="st">${pill(i.status)}</span>
        <span class="val"><small>Estimado</small>${moeda(i.valor_estimado)}</span>
        <span class="val"><small>Pago</small>${moeda(i.valor_pago)} ${difEstimado(i)}</span>
        <span class="ent"><small>Entrega</small>${i.entregue_em ? 'Entregue ' + data(i.entregue_em) : i.previsao_entrega ? 'Prevista ' + data(i.previsao_entrega) : '—'}</span>
        <span class="ins"><small>Instalação</small>${pill(i.instalacao)}</span>
      </a>`).join('')}</div>`).join('');

  const abertos = r.reembolsos.filter(rb => ['Aguardando pagamento', 'Pagamento informado'].includes(rb.status));
  const reembolsosHtml = (r.reembolsos.length || (admin && r.semReembolso.length)) ? `
  <section class="cartao" id="reembolsos">
    <h2>Reembolso das compras ${abertos.length ? `<span class="mini">${moeda(abertos.reduce((a, x) => a + x.total, 0))} em aberto</span>` : ''}</h2>
    ${r.reembolsos.length ? `<div class="tabela-rolagem"><table class="tabela"><thead><tr><th>Nº</th><th>Criado em</th><th>Itens</th><th>Total</th><th>Vencimento</th><th>Situação</th><th></th></tr></thead><tbody>
    ${r.reembolsos.map(rb => `<tr><td>${esc(codigoReembolso(u, rb))}</td><td>${data(rb.criado_em)}</td><td class="num">${db.prepare('SELECT COUNT(*) n FROM itens WHERE reembolso_id = ?').get(rb.id).n}</td><td class="num">${moeda(rb.total)}</td><td>${data(rb.vencimento)}</td><td>${pillReembolso(rb)}</td><td><a href="/reembolsos/${rb.id}">Abrir</a></td></tr>`).join('')}
    </tbody></table></div>` : ''}
    ${admin && r.semReembolso.length ? `
    <h3>Compras ainda não cobradas</h3>
    <form method="post" action="/u/${u.id}/reembolsos" class="lote">
      ${r.semReembolso.map(i => `<label class="check"><input type="checkbox" name="itens" value="${i.id}" checked> ${esc(i.nome)} · ${moeda(i.valor_pago)}${i.comprado_em ? ` <span class="mini">comprado em ${data(i.comprado_em)}</span>` : ''}</label>`).join('')}
      <p class="mini">Total marcado: ${moeda(r.semReembolso.reduce((a, i) => a + i.valor_pago, 0))} · vencimento em 3 dias úteis · PIX ${esc(PIX_TIPO)} ${esc(PIX_CHAVE)}</p>
      <button>Gerar demonstrativo de reembolso</button>
    </form>` : ''}
  </section>` : '';

  const parcelas = `
  <section class="cartao" id="pacote">
    <h2>Pacote Stay22 <span class="mini">${moeda(r.pacoteRecebido)} pagos de ${moeda(r.pacoteTotal)}</span></h2>
    <div class="tabela-rolagem"><table class="tabela"><thead><tr><th>Parcela</th><th>Vencimento</th><th>Valor</th><th>Situação</th>${admin ? '<th></th>' : ''}</tr></thead><tbody>
    ${r.parcelas.map(p => {
      const sit = p.pago_em ? `<span class="pill verde">Paga em ${data(p.pago_em)}</span>` : p.vencimento && p.vencimento < hoje ? '<span class="pill vermelho">Vencida</span>' : '<span class="pill cinza">Em aberto</span>';
      return admin ? `<tr><td>${esc(p.descricao)}</td><td colspan="4">
        <form method="post" action="/parcelas/${p.id}" class="inline">
          <input type="date" name="vencimento" value="${esc(p.vencimento || '')}" aria-label="Vencimento">
          <input name="valor" value="${esc(String(p.valor).replace('.', ','))}" aria-label="Valor" class="curto">
          <label class="mini">Paga em <input type="date" name="pago_em" value="${esc(p.pago_em || '')}"></label>
          ${sit}<button class="pequeno">Salvar</button></form></td></tr>`
        : `<tr><td>${esc(p.descricao)}</td><td>${data(p.vencimento)}</td><td class="num">${moeda(p.valor)}</td><td>${sit}</td></tr>`;
    }).join('')}
    </tbody></table></div>
  </section>`;

  const cronograma = `
  <section class="cartao" id="cronograma">
    <h2>Cronograma</h2>
    <div class="etapas">${etapas.map(e => admin ? `
      <form method="post" action="/etapas/${e.id}" class="etapa">
        <div class="etapa-nome"><strong>${esc(e.nome)}</strong><span class="mini">${esc(e.responsavel || '')}</span></div>
        <label class="mini">Prazo<input type="date" name="prazo" value="${esc(e.prazo || '')}"></label>
        <label class="mini">Status<select name="status">${options(STATUS_ETAPA, e.status)}</select></label>
        <label class="mini">Concluída em<input type="date" name="concluida_em" value="${esc(e.concluida_em || '')}"></label>
        <label class="mini obs">Observação<input name="obs" value="${esc(e.obs || '')}"></label>
        <button class="pequeno">Salvar</button>
      </form>` : `
      <div class="etapa leitura ${e.prazo && e.prazo < hoje && e.status !== 'Concluída' ? 'atrasada' : ''}">
        <div class="etapa-nome"><strong>${esc(e.nome)}</strong><span class="mini">${esc(e.responsavel || '')}${e.obs ? ' · ' + esc(e.obs) : ''}</span></div>
        <span class="mini">${e.status === 'Concluída' ? 'Concluída em ' + data(e.concluida_em) : e.prazo ? 'Prazo ' + data(e.prazo) : ''}</span>
        ${pill(e.status)}
      </div>`).join('')}</div>
    ${admin ? `<form method="post" action="/u/${u.id}/etapas" class="inline novo"><input name="nome" placeholder="Nova etapa" required><input name="responsavel" placeholder="Responsável"><input type="date" name="prazo"><button class="pequeno">Adicionar etapa</button></form>` : ''}
  </section>`;

  const prazo = !admin ? '' : `
  <section class="cartao" id="prazo">
    <h2>Prazo de entrega <span class="mini">só a equipe vê este quadro</span></h2>
    <dl class="dados">
      <dt>Assinatura do contrato</dt><dd>${data(u.data_assinatura) || '—'}</dd>
      <dt>Prazo contratual</dt><dd>${u.prazo_dias} dias corridos (cl. 6.1)</dd>
      <dt>Dias suspensos</dt><dd>${totalSusp} dia(s) (cl. 6.3)${susp.length > 1 ? ' · períodos que se sobrepõem contam uma vez só' : ''}</dd>
      <dt>Entrega prevista</dt><dd><strong>${r.entrega ? data(r.entrega) : '—'}</strong></dd>
    </dl>
    ${susp.length ? `<ul class="historico" style="margin-top:12px">${susp.map(sp => `<li><div><strong>${esc(sp.motivo)}</strong></div><span class="mini">${data(sp.inicio)} a ${sp.fim ? data(sp.fim) : 'em aberto (contando até hoje)'} · ${diasSuspensao(sp)} dia(s)${sp.obs ? ' · ' + esc(sp.obs) : ''}</span>
      ${admin ? `<form method="post" action="/suspensoes/${sp.id}" class="inline" style="margin-top:6px"><label class="mini">Fim <input type="date" name="fim" value="${esc(sp.fim || '')}"></label><button class="pequeno">Salvar</button><label class="mini check"><input type="checkbox" name="excluir"> excluir</label></form>` : ''}</li>`).join('')}</ul>` : ''}
    ${admin ? `<details class="opcional" style="margin-top:14px"><summary>Registrar suspensão do prazo</summary>
      <form method="post" action="/u/${u.id}/suspensoes" class="form grade2" style="margin-top:10px">
        <label class="largo">Motivo (cl. 6.3)<select name="motivo" required>${options(MOTIVOS_SUSPENSAO, null)}</select></label>
        <label>Início da suspensão<input type="date" name="inicio" required></label>
        <label>Fim (deixe vazio se ainda não terminou)<input type="date" name="fim"></label>
        <label class="largo">Observação<input name="obs" placeholder="Ex.: chaves deveriam ser entregues até 11/11 e foram entregues em 16/11"></label>
        <button>Registrar</button>
      </form></details>` : ''}
  </section>`;

  const docs = `
  <section class="cartao" id="documentos">
    <h2>Notas fiscais e comprovantes <span class="mini">${anexos.length} arquivo(s)</span></h2>
    ${anexos.length ? `<ul class="anexos">${anexos.map(a => `<li><a href="/anexos/${a.id}" target="_blank" rel="noopener">${esc(a.tipo)}${a.item_nome ? ' · ' + esc(a.item_nome) : ''}</a> <span class="mini">${esc(a.nome_original || '')} · ${U.dataHora(a.criado_em)}</span></li>`).join('')}</ul>` : '<p class="mini">Nenhum arquivo ainda. Os anexos de cada item aparecem aqui.</p>'}
    ${admin ? `<p><a href="/u/${u.id}/exportar.csv">Baixar planilha completa da unidade (CSV)</a></p>` : ''}
  </section>`;

  const historico = `
  <section class="cartao" id="historico">
    <h2>Histórico</h2>
    <ul class="historico">${hist.map(h => `<li><span class="mini">${U.dataHora(h.criado_em)} · ${esc(h.quem || 'Sistema')}</span><div>${esc(h.acao)}${h.item_nome ? ` · <a href="/itens/${h.item_id}">${esc(h.item_nome)}</a>` : ''}${h.detalhes ? `<span class="mini"> — ${esc(h.detalhes)}</span>` : ''}</div></li>`).join('') || '<li class="mini">Sem registros.</li>'}</ul>
  </section>`;

  const prontos = r.itens.filter(i => ['Orçado', 'Revisar', 'Link enviado'].includes(i.status) && i.link && i.valor_orcado);
  const adminExtra = admin ? `
  <section class="cartao" id="lote">
    <h2>Enviar vários itens numa mensagem</h2>
    ${prontos.length ? `<form method="post" action="/u/${u.id}/enviar-lote" target="_blank">
      <p class="mini">Itens com link e valor cadastrados. Marque os que quer mandar juntos (por exemplo, da mesma loja).</p>
      <div class="lote">${prontos.map(i => `<label class="check"><input type="checkbox" name="itens" value="${i.id}"> <span>${esc(i.nome)} <span class="mini">· ${esc(i.loja || '')} · ${moeda(i.valor_orcado)}${i.cupom ? ' · cupom ' + esc(i.cupom) : ''}${i.link_enviado_em ? ' · já enviado em ' + data(i.link_enviado_em) : ''}</span></span></label>`).join('')}</div>
      <button class="whatsapp">Enviar os marcados pelo WhatsApp</button>
    </form>` : '<p class="mini">Quando houver itens com link e valor cadastrados, eles aparecem aqui para enviar juntos.</p>'}
  </section>
  <section class="cartao" id="estimados">
    <h2>Valores estimados no material <span class="mini">soma ${moeda(r.estimado)} · verba do contrato ${moeda(u.verba_estimada)}</span></h2>
    <p class="mini">Valor de cada item na proposta/material enviado ao proprietário. É a base para comparar com o que foi pago (cl. 5.2).</p>
    <form method="post" action="/u/${u.id}/estimados">
      <div class="tabela-rolagem"><table class="tabela"><thead><tr><th>Item</th><th>Estimado (R$)</th><th>Pago</th></tr></thead><tbody>
      ${r.itens.filter(i => i.status !== 'Cancelado').map(i => `<tr><td>${esc(i.nome)} <span class="mini">${esc(i.categoria)}</span></td><td><input name="est_${i.id}" class="curto" inputmode="decimal" value="${i.valor_estimado ? esc(String(i.valor_estimado).replace('.', ',')) : ''}" aria-label="Estimado ${esc(i.nome)}"></td><td class="num">${moeda(i.valor_pago)} ${difEstimado(i)}</td></tr>`).join('')}
      </tbody></table></div>
      <button>Salvar valores estimados</button>
    </form>
  </section>
  <section class="cartao" id="novo-item">
    <h2>Adicionar item</h2>
    <form method="post" action="/u/${u.id}/itens" class="form grade3">
      <label>Categoria<input name="categoria" list="cats" required></label>
      <label>Item<input name="nome" required></label>
      <label>Quantidade<input name="qtd" value="1"></label>
      <label>Montagem / instalação<select name="instalacao">${options(STATUS_INSTALACAO, 'Não precisa')}</select></label>
      <datalist id="cats">${[...new Set(r.itens.map(i => i.categoria))].map(c => `<option value="${esc(c)}">`).join('')}</datalist>
      <button>Adicionar</button>
    </form>
  </section>
  <section class="cartao" id="config">
    <h2>Dados da unidade</h2>
    <form method="post" action="/u/${u.id}/config" class="form grade2">${formUnidade(u, proprietarios(), false)}<button>Salvar dados</button></form>
    <details class="perigo"><summary>Excluir unidade</summary>
      <p class="mini">Apaga a unidade com todos os itens, parcelas, cronograma, arquivos e histórico. Não tem volta.</p>
      <form method="post" action="/u/${u.id}/excluir" class="inline"><label class="mini">Digite o número da unidade para confirmar <input name="confirmo" required class="curto"></label><button class="vermelho pequeno">Excluir unidade</button></form>
    </details>
  </section>` : '';

  const corpoUnidade = `
  <section class="hero-unidade">
    <div class="hero-txt">
      ${/athenas/i.test(u.edificio) ? '<img src="/public/logo-athenas-branca.png" alt="Edifício Athenas" class="hero-ath">' : `<p class="sobre">${esc(u.edificio)}</p>`}
      <h1>Unidade ${esc(u.numero)}</h1>
      <p>${prop ? esc(prop.nome) : 'Sem proprietário vinculado'}${u.area ? ' · ' + esc(u.area) : ''}</p>
      <p class="hero-mini">${u.data_assinatura ? 'Contrato assinado em ' + data(u.data_assinatura) : ''}${admin ? `${u.data_assinatura ? ' · ' : ''}prazo de ${u.prazo_dias} dias` : ''}</p>
    </div>
    <div class="hero-lado">
      ${pill(u.status)}
      <div class="hero-entrega"><span>Entrega prevista</span><strong>${r.entrega ? data(r.entrega) : '—'}</strong><em>${r.diasRestantes === null ? '' : r.diasRestantes >= 0 ? `faltam ${r.diasRestantes} dias` : `${Math.abs(r.diasRestantes)} dias de atraso`}</em>${admin && susp.length ? `<em class="hero-susp">inclui ${totalSusp} dia(s) de prazo suspenso (cl. 6.3) · só a equipe vê</em>` : ''}${admin ? `<a class="hero-link" href="#prazo">Ajustar prazo</a> · <a class="hero-link" href="/u/${u.id}?visao=proprietario">Ver como o proprietário</a>` : ''}</div>
    </div>
  </section>
  ${kpis}
  <nav class="atalhos">
    <a href="#itens">Itens</a>${admin ? '<a href="#lote">Enviar vários</a>' : ''}${r.reembolsos.length || (admin && r.semReembolso.length) ? '<a href="#reembolsos">Reembolsos</a>' : ''}<a href="#pacote">Pacote Stay22</a><a href="#cronograma">Cronograma</a>${admin ? '<a href="#prazo">Prazo de entrega</a>' : ''}<a href="#documentos">Notas e comprovantes</a>${admin ? '<a href="#estimados">Valores estimados</a><a href="#novo-item">Adicionar item</a><a href="#config">Dados da unidade</a>' : ''}<a href="#historico">Histórico</a>
  </nav>
  ${alertas.length ? `<section class="cartao alerta"><h2>Atenção</h2><ul class="lista-alertas">${alertas.map(a => `<li>${a}</li>`).join('')}</ul></section>` : ''}
  ${aguardando}
  <section class="cartao" id="itens">
    <h2>Itens da montagem</h2>
    ${chips}
    ${listaItens ? `<div class="item cab"><span>Item</span><span>Status da compra</span><span>Estimado</span><span>Pago</span><span>Entrega</span><span>Montagem / instalação</span></div>` + listaItens : '<p class="mini">Nenhum item com esse status.</p>'}
  </section>
  ${reembolsosHtml}
  ${parcelas}
  ${cronograma}
  ${prazo}
  ${docs}
  ${adminExtra}
  ${historico}`;
  pagina(req, res, `Unidade ${u.numero}`, verPrevia ? previa(corpoUnidade, `/u/${u.id}`) : corpoUnidade);
});

app.post('/u/:id/estimados', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const itens = db.prepare('SELECT * FROM itens WHERE unidade_id = ?').all(u.id);
  const mudou = [];
  for (const it of itens) {
    const k = 'est_' + it.id;
    if (!(k in req.body)) continue;
    const v = U.lerMoeda(req.body[k]);
    if ((v || null) === (it.valor_estimado || null)) continue;
    salvarItem(it, { valor_estimado: v });
    mudou.push(`${it.nome}: ${moeda(it.valor_estimado) || '—'} → ${moeda(v) || '—'}`);
  }
  if (mudou.length) registrar(u.id, null, req.usuario.id, 'Valores estimados atualizados', mudou.join('; ').slice(0, 1500));
  res.redirect('/u/' + u.id + '?msg=salvo#estimados');
});

app.post('/u/:id/excluir', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  if (String(req.body.confirmo || '').trim() !== String(u.numero)) return res.redirect('/u/' + u.id + '#config');
  for (const a of db.prepare('SELECT arquivo FROM anexos WHERE unidade_id = ?').all(u.id)) fs.unlink(path.join(DATA_DIR, 'anexos', path.basename(a.arquivo)), () => {});
  db.prepare('DELETE FROM unidades WHERE id = ?').run(u.id);
  console.log(`Unidade ${u.numero} (id ${u.id}) excluída por usuário ${req.usuario.id}`);
  res.redirect('/?msg=excluido');
});

app.post('/u/:id/enviar-lote', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const prop = u.proprietario_id ? db.prepare('SELECT * FROM usuarios WHERE id = ?').get(u.proprietario_id) : null;
  if (!prop) return erro(req, res, 400, 'Vincule um proprietário à unidade.');
  const ids = [].concat(req.body.itens || []).map(Number).filter(Boolean);
  const itens = ids.map(id => db.prepare('SELECT * FROM itens WHERE id = ? AND unidade_id = ?').get(id, u.id)).filter(Boolean);
  if (!itens.length) return res.redirect('/u/' + u.id + '#lote');
  const agora = U.agora();
  const l = [`Olá, ${primeiroNome(prop.nome)}! Tudo bem?`, '', `Separei ${itens.length} itens para a montagem da unidade ${u.numero}:`, ''];
  itens.forEach((it, n) => {
    const novo = { link_enviado_em: agora };
    if (['A orçar', 'Orçado', 'Revisar'].includes(it.status)) novo.status = 'Link enviado';
    salvarItem(it, novo);
    registrar(u.id, it.id, req.usuario.id, it.link_enviado_em ? 'Link reenviado ao proprietário (lote)' : 'Link enviado ao proprietário (lote)', `${it.loja || ''} ${moeda(it.valor_orcado)}`.trim());
    l.push(`${n + 1}. *${it.nome}*${it.qtd && it.qtd !== '1' ? ` (${it.qtd})` : ''}`);
    l.push(`   ${[it.voltagem ? `*${it.voltagem}*` : null, it.loja, moeda(it.valor_orcado)].filter(Boolean).join(' · ')}${it.cupom ? ` · cupom *${it.cupom}*` : ''}${it.oferta_ate ? ` · oferta até ${data(it.oferta_ate)}` : ''}`);
    if (it.link && /^https?:\/\//i.test(it.link)) l.push(`   Comprar: ${U.limparLink(it.link)}`);
  });
  const total = itens.reduce((a, i) => a + (Number(i.valor_orcado) || 0), 0);
  l.push('', `Total orçado: ${moeda(total)}`, '', `Entrega: ${enderecoEntrega(u)}`, 'Nota fiscal no seu nome e CPF.',
    '', 'Depois de comprar, registre cada compra e anexe o comprovante no painel:', `${baseUrl(req)}/u/${u.id}`,
    '', 'Qualquer dúvida, estou à disposição.', 'Stay22');
  res.redirect(`https://wa.me/${U.waNumero(prop.whatsapp)}?text=${encodeURIComponent(l.join('\n'))}`);
});

// Ajusta os prazos das etapas presas à entrega (vistoria e prestação de contas) quando a entrega muda.
function atualizarEtapasDeEntrega(u, antes) {
  const depois = entregaPrevista(u);
  if (!antes || !depois || antes === depois) return;
  db.prepare("UPDATE etapas SET prazo = ? WHERE unidade_id = ? AND prazo = ? AND status <> 'Concluída'").run(depois, u.id, antes);
}
app.post('/u/:id/suspensoes', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const inicio = U.lerData(req.body.inicio), fim = U.lerData(req.body.fim);
  if (!inicio || !MOTIVOS_SUSPENSAO.includes(req.body.motivo) || (fim && fim < inicio)) return erro(req, res, 400, 'Confira o motivo e as datas (o fim não pode ser antes do início).');
  const antes = entregaPrevista(u);
  db.prepare('INSERT INTO suspensoes (unidade_id, inicio, fim, motivo, obs, criado_em) VALUES (?,?,?,?,?,?)').run(u.id, inicio, fim, req.body.motivo, req.body.obs || null, U.agora());
  atualizarEtapasDeEntrega(u, antes);
  registrar(u.id, null, req.usuario.id, 'Prazo suspenso (cl. 6.3)', `${req.body.motivo} · ${data(inicio)} a ${fim ? data(fim) : 'em aberto'} · entrega ${data(antes)} → ${data(entregaPrevista(u))}`);
  res.redirect('/u/' + u.id + '?msg=salvo#prazo');
});
app.post('/suspensoes/:id', exigirLogin, exigirAdmin, (req, res) => {
  const sp = db.prepare('SELECT * FROM suspensoes WHERE id = ?').get(Number(req.params.id));
  if (!sp) return erro(req, res, 404, 'Suspensão não encontrada.');
  const u = unidadeComAcesso(req, sp.unidade_id);
  const antes = entregaPrevista(u);
  if (req.body.excluir) {
    db.prepare('DELETE FROM suspensoes WHERE id = ?').run(sp.id);
    atualizarEtapasDeEntrega(u, antes);
    registrar(u.id, null, req.usuario.id, 'Suspensão do prazo excluída', `${sp.motivo} · entrega ${data(antes)} → ${data(entregaPrevista(u))}`);
  } else {
    const fim = U.lerData(req.body.fim);
    if (fim && fim < sp.inicio) return erro(req, res, 400, 'O fim não pode ser antes do início.');
    db.prepare('UPDATE suspensoes SET fim = ? WHERE id = ?').run(fim, sp.id);
    atualizarEtapasDeEntrega(u, antes);
    registrar(u.id, null, req.usuario.id, 'Suspensão do prazo atualizada', `${sp.motivo} · fim ${fim ? data(fim) : 'em aberto'} · entrega ${data(antes)} → ${data(entregaPrevista(u))}`);
  }
  res.redirect('/u/' + u.id + '?msg=salvo#prazo');
});

app.post('/u/:id/itens', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const { categoria, nome, qtd, instalacao } = req.body;
  if (!categoria || !nome) return erro(req, res, 400, 'Informe categoria e item.');
  const ordem = db.prepare('SELECT COALESCE(MAX(ordem), 0) + 1 o FROM itens WHERE unidade_id = ?').get(u.id).o;
  const r = db.prepare('INSERT INTO itens (unidade_id, ordem, categoria, nome, qtd, instalacao, atualizado_em) VALUES (?,?,?,?,?,?,?)')
    .run(u.id, ordem, categoria.trim(), nome.trim(), qtd || null, STATUS_INSTALACAO.includes(instalacao) ? instalacao : 'Não precisa', U.agora());
  registrar(u.id, Number(r.lastInsertRowid), req.usuario.id, 'Item adicionado', nome.trim());
  res.redirect('/itens/' + r.lastInsertRowid + '?msg=item');
});

app.post('/u/:id/etapas', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const ordem = db.prepare('SELECT COALESCE(MAX(ordem), 0) + 1 o FROM etapas WHERE unidade_id = ?').get(u.id).o;
  db.prepare('INSERT INTO etapas (unidade_id, ordem, nome, responsavel, prazo) VALUES (?,?,?,?,?)').run(u.id, ordem, req.body.nome, req.body.responsavel || null, U.lerData(req.body.prazo));
  registrar(u.id, null, req.usuario.id, 'Etapa adicionada', req.body.nome);
  res.redirect('/u/' + u.id + '?msg=salvo#cronograma');
});

app.post('/etapas/:id', exigirLogin, exigirAdmin, (req, res) => {
  const e = db.prepare('SELECT * FROM etapas WHERE id = ?').get(Number(req.params.id));
  if (!e) return erro(req, res, 404, 'Etapa não encontrada.');
  const status = STATUS_ETAPA.includes(req.body.status) ? req.body.status : e.status;
  let concl = U.lerData(req.body.concluida_em);
  if (status === 'Concluída' && !concl) concl = U.hoje();
  db.prepare('UPDATE etapas SET prazo = ?, status = ?, concluida_em = ?, obs = ? WHERE id = ?').run(U.lerData(req.body.prazo), status, concl, req.body.obs || null, e.id);
  if (status !== e.status) registrar(e.unidade_id, null, req.usuario.id, 'Etapa: ' + e.nome, `${e.status} → ${status}`);
  res.redirect('/u/' + e.unidade_id + '?msg=salvo#cronograma');
});

app.post('/parcelas/:id', exigirLogin, exigirAdmin, (req, res) => {
  const p = db.prepare('SELECT * FROM parcelas WHERE id = ?').get(Number(req.params.id));
  if (!p) return erro(req, res, 404, 'Parcela não encontrada.');
  const pago = U.lerData(req.body.pago_em);
  const valor = U.lerMoeda(req.body.valor) ?? p.valor;
  db.prepare('UPDATE parcelas SET vencimento = ?, valor = ?, pago_em = ? WHERE id = ?').run(U.lerData(req.body.vencimento), valor, pago, p.id);
  db.prepare('UPDATE unidades SET pacote_valor = (SELECT SUM(valor) FROM parcelas WHERE unidade_id = ?) WHERE id = ?').run(p.unidade_id, p.unidade_id);
  if (pago !== p.pago_em) registrar(p.unidade_id, null, req.usuario.id, 'Pacote Stay22: ' + p.descricao, pago ? `paga em ${data(pago)} (${moeda(valor)})` : 'pagamento desmarcado');
  res.redirect('/u/' + p.unidade_id + '?msg=salvo');
});

// ---------- Item ----------
const VOLTAGENS = ['110V', '220V', 'Bivolt'];
const CAMPOS_ITEM = {
  categoria: 'Categoria', nome: 'Item', qtd: 'Quantidade', voltagem: 'Voltagem', status: 'Status', valor_estimado: 'Valor estimado', valor_orcado: 'Valor orçado', valor_pago: 'Valor pago',
  loja: 'Loja', link: 'Link', oferta_ate: 'Oferta até', cupom: 'Cupom', dica_compra: 'Dica de compra', forma_pagamento: 'Forma de pagamento', parcelas_cartao: 'Parcelas no cartão',
  numero_pedido: 'Nº do pedido', link_enviado_em: 'Link enviado em', comprado_em: 'Comprado em', previsao_entrega: 'Previsão de entrega',
  entregue_em: 'Entregue em', instalacao: 'Instalação', instalador: 'Quem instala', instalacao_data: 'Data da instalação',
  nf_ok: 'NF em nome do proprietário', obs_interna: 'Observação interna',
};
const fmtCampo = (k, v) => v === null || v === undefined || v === '' ? '—'
  : ['valor_estimado', 'valor_orcado', 'valor_pago'].includes(k) ? moeda(v)
  : ['oferta_ate', 'link_enviado_em', 'comprado_em', 'previsao_entrega', 'entregue_em', 'instalacao_data'].includes(k) ? data(v)
  : k === 'nf_ok' ? (v ? 'sim' : 'não') : String(v);

function mudancas(antes, depois, ignorar = []) {
  return Object.keys(depois).filter(k => !ignorar.includes(k) && String(antes[k] ?? '') !== String(depois[k] ?? ''))
    .map(k => `${CAMPOS_ITEM[k] || k}: ${fmtCampo(k, antes[k])} → ${fmtCampo(k, depois[k])}`);
}
function salvarItem(it, novo) {
  const ks = Object.keys(novo);
  db.prepare(`UPDATE itens SET ${ks.map(k => k + ' = ?').join(', ')}, atualizado_em = ? WHERE id = ?`).run(...ks.map(k => novo[k]), U.agora(), it.id);
}

const subir = multer({
  storage: multer.diskStorage({
    destination: path.join(DATA_DIR, 'anexos'),
    filename: (req, f, cb) => cb(null, crypto.randomBytes(12).toString('hex') + path.extname(f.originalname || '').toLowerCase().replace(/[^.a-z0-9]/g, '').slice(0, 6)),
  }),
  limits: { fileSize: 15 * 1024 * 1024, files: 1 },
  fileFilter: (req, f, cb) => cb(null, /^(application\/pdf|image\/(jpeg|png|webp|heic|heif))$/.test(f.mimetype)),
});
function descartar(req) { if (req.file) fs.unlink(req.file.path, () => {}); }
function guardarAnexo(req, u, it, tipo) {
  if (!req.file) return false;
  db.prepare('INSERT INTO anexos (unidade_id, item_id, tipo, arquivo, nome_original, mime, enviado_por, criado_em) VALUES (?,?,?,?,?,?,?,?)')
    .run(u.id, it ? it.id : null, TIPOS_ANEXO.includes(tipo) ? tipo : 'Outro', req.file.filename, String(req.file.originalname || '').slice(0, 120), req.file.mimetype, req.usuario.id, U.agora());
  registrar(u.id, it ? it.id : null, req.usuario.id, 'Arquivo anexado', `${tipo}: ${req.file.originalname}`);
  return true;
}

function enderecoEntrega(u) { return u.endereco_entrega || `Edifício Athenas – unidade ${u.numero}, São Lourenço/MG`; }
function mensagemWhatsApp(req, it, u, prop) {
  const linhas = [
    `Olá, ${primeiroNome(prop && prop.nome)}! Tudo bem?`, '',
    `Separei mais um item para a montagem da unidade ${u.numero}:`, '',
    `*${it.nome}*${it.qtd && it.qtd !== '1' ? ` (${it.qtd})` : ''}`,
  ];
  if (it.voltagem) linhas.push(`Voltagem: *${it.voltagem}*`);
  if (it.loja) linhas.push(`Loja: ${it.loja}`);
  if (it.valor_orcado) linhas.push(`Valor: ${moeda(it.valor_orcado)}`);
  if (it.oferta_ate) linhas.push(`Preço promocional válido até ${data(it.oferta_ate)}`);
  if (it.cupom) linhas.push(`Cupom de desconto: *${it.cupom}*`);
  if (it.dica_compra) linhas.push(`Dica: ${it.dica_compra}`);
  if (it.link && /^https?:\/\//i.test(it.link)) linhas.push('', 'Link para compra:', U.limparLink(it.link));
  linhas.push('', `Entrega: ${enderecoEntrega(u)}`, 'Nota fiscal no seu nome e CPF.',
    '', 'Depois de comprar, registre a compra e anexe o comprovante no painel:', `${baseUrl(req)}/itens/${it.id}`,
    '', 'Qualquer dúvida, estou à disposição.', 'Stay22');
  return linhas.join('\n');
}

app.get('/itens/:id', exigirLogin, (req, res) => {
  const x = itemComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Item não encontrado.');
  const { it, u } = x;
  const verPrevia = ehPrevia(req);
  const admin = ehAdmin(req) && !verPrevia;
  const prop = u.proprietario_id ? db.prepare('SELECT * FROM usuarios WHERE id = ?').get(u.proprietario_id) : null;
  const anexos = db.prepare('SELECT * FROM anexos WHERE item_id = ? ORDER BY id DESC').all(it.id);
  const hist = db.prepare('SELECT h.*, us.nome AS quem FROM historico h LEFT JOIN usuarios us ON us.id = h.usuario_id WHERE h.item_id = ? ORDER BY h.id DESC').all(it.id);
  const pa = prazoAprovacao(it);
  const endereco = enderecoEntrega(u);
  const linkLoja = it.link && /^https?:\/\//i.test(it.link) ? it.link : null;

  const detalhes = `
  <dl class="dados">
    <dt>Status</dt><dd>${pill(it.status)}</dd>
    <dt>Quantidade</dt><dd>${esc(it.qtd || '—')}</dd>
    ${it.voltagem ? `<dt>Voltagem</dt><dd><strong>${esc(it.voltagem)}</strong></dd>` : ''}
    <dt>Loja</dt><dd>${esc(it.loja || '—')}</dd>
    ${it.valor_estimado ? `<dt>Estimado no material</dt><dd>${moeda(it.valor_estimado)}</dd>` : ''}
    <dt>Valor orçado</dt><dd>${moeda(it.valor_orcado)}</dd>
    ${it.oferta_ate ? (it.oferta_ate < U.hoje() ? `<dt>Oferta</dt><dd>venceu em ${data(it.oferta_ate)}: confira o preço antes de comprar</dd>` : `<dt>Oferta válida até</dt><dd class="oferta">${data(it.oferta_ate)}</dd>`) : ''}
    ${it.cupom ? `<dt>Cupom</dt><dd><code>${esc(it.cupom)}</code></dd>` : ''}
    ${it.link_enviado_em ? `<dt>Enviado em</dt><dd>${data(it.link_enviado_em)}${it.status === 'Link enviado' ? ` · aprovar até ${data(pa)}` : ''}</dd>` : ''}
    ${it.valor_pago ? `<dt>Valor pago</dt><dd>${moeda(it.valor_pago)} ${difEstimado(it)}${it.forma_pagamento ? ' · ' + esc(it.forma_pagamento) : ''}${it.parcelas_cartao ? ` em ${it.parcelas_cartao}x` : ''}</dd>` : ''}
    ${it.numero_pedido ? `<dt>Nº do pedido</dt><dd>${esc(it.numero_pedido)}</dd>` : ''}
    ${it.comprado_em ? `<dt>Comprado em</dt><dd>${data(it.comprado_em)}</dd>` : ''}
    <dt>Entrega</dt><dd>${it.entregue_em ? 'Entregue em ' + data(it.entregue_em) : it.previsao_entrega ? 'Prevista para ' + data(it.previsao_entrega) : '—'}</dd>
    <dt>Montagem / instalação</dt><dd>${pill(it.instalacao)}${it.instalacao_data ? ' ' + data(it.instalacao_data) : ''}${it.instalador ? ' · ' + esc(it.instalador) : ''}</dd>
    ${it.msg_proprietario ? `<dt>Mensagem do proprietário</dt><dd>${esc(it.msg_proprietario)}</dd>` : ''}
  </dl>`;

  const podeComprar = ['Link enviado', 'Orçado', 'Revisar'].includes(it.status) && (admin || it.status !== 'Orçado');
  const compra = podeComprar ? `
  <section class="cartao destaque">
    <h2>${admin ? 'Registrar compra (pelo proprietário)' : 'Comprar este item'}</h2>
    ${linkLoja ? `<a class="botao grande" href="${esc(linkLoja)}" target="_blank" rel="noopener noreferrer">Abrir na loja${it.loja ? ' · ' + esc(it.loja) : ''}</a>` : '<p class="mini">O link da loja ainda não foi cadastrado.</p>'}
    <div class="dados-compra">
      ${it.cupom ? `<div class="copiavel"><span class="rotulo">Cupom de desconto</span><code class="cupom">${esc(it.cupom)}</code><button type="button" class="copiar pequeno claro" data-copiar="${esc(it.cupom)}">Copiar cupom</button></div>` : ''}
      <div class="copiavel"><span class="rotulo">Destinatário</span><span>${esc(prop ? prop.nome : '')}</span>${prop ? `<button type="button" class="copiar pequeno claro" data-copiar="${esc(prop.nome)}">Copiar</button>` : ''}</div>
      <div class="copiavel"><span class="rotulo">Endereço de entrega</span><span>${esc(endereco)}</span><button type="button" class="copiar pequeno claro" data-copiar="${esc(endereco)}">Copiar</button></div>
      ${it.voltagem ? `<div class="dica"><strong>Atenção:</strong> escolha a voltagem <strong>${esc(it.voltagem)}</strong> na loja.</div>` : ''}
      ${it.dica_compra ? `<div class="dica"><strong>Dica da Stay22:</strong> ${esc(it.dica_compra)}</div>` : ''}
    </div>
    <div class="instrucoes">
      <strong>Na hora da compra</strong>
      <ul><li>Nota fiscal no nome e CPF do proprietário</li><li>Depois de pagar, registre a compra aqui embaixo e anexe o comprovante</li></ul>
    </div>
    <h3 class="passo">Já comprou? Registre aqui</h3>
    <form method="post" action="/itens/${it.id}/comprei" enctype="multipart/form-data" class="form grade2">
      <label>Valor pago (R$)<input name="valor_pago" inputmode="decimal" required value="${it.valor_orcado ? esc(String(it.valor_orcado).replace('.', ',')) : ''}" placeholder="0,00"></label>
      <label>Forma de pagamento<select name="forma_pagamento" required><option value="">Selecione</option>${options(FORMAS_PAGAMENTO, null)}</select></label>
      <label class="largo">Comprovante ou print do pedido (PDF ou foto)<input type="file" name="arquivo" accept="application/pdf,image/*"></label>
      <details class="largo opcional"><summary>Mais detalhes (opcional)</summary>
        <div class="form grade3">
          <label>Parcelas (se cartão)<input name="parcelas_cartao" type="number" min="1" max="24"></label>
          <label>Nº do pedido<input name="numero_pedido"></label>
          <label>Previsão de entrega<input name="previsao_entrega" type="date"></label>
        </div>
      </details>
      <button>Registrar compra</button>
    </form>
    ${!admin ? `
    <details class="revisar"><summary>Prefiro outra opção para este item</summary>
      <form method="post" action="/itens/${it.id}/revisar" class="form">
        <label>Conte o que prefere (outro modelo, outra cor, outro valor…)<textarea name="msg" rows="3" required></textarea></label>
        <button class="claro">Enviar para a Stay22</button>
      </form>
    </details>` : ''}
  </section>` : '';

  const posCompra = !admin && ['Comprado', 'Entregue'].includes(it.status) ? `
  <section class="cartao">
    <h2>Atualizar a compra</h2>
    <form method="post" action="/itens/${it.id}/acompanhar" enctype="multipart/form-data" class="form grade2">
      <label>Previsão de entrega<input name="previsao_entrega" type="date" value="${esc(it.previsao_entrega || '')}"></label>
      <label>Tipo do arquivo<select name="tipo">${options(TIPOS_ANEXO, 'Nota fiscal')}</select></label>
      <label class="largo">Anexar nota fiscal ou comprovante<input type="file" name="arquivo" accept="application/pdf,image/*"></label>
      <button>Salvar</button>
    </form>
  </section>` : '';

  const wa = prop ? `https://wa.me/${U.waNumero(prop.whatsapp)}?text=${encodeURIComponent(mensagemWhatsApp(req, it, u, prop))}` : null;
  const edicao = admin ? `
  <section class="cartao destaque">
    <h2>Enviar ao proprietário</h2>
    ${!it.link || !it.valor_orcado ? '<p class="mini">Cadastre o link e o valor orçado abaixo antes de enviar.</p>' : ''}
    ${wa ? `<form method="post" action="/itens/${it.id}/enviar" target="_blank" class="inline"><button class="whatsapp" ${!it.link || !it.valor_orcado ? 'disabled' : ''}>${it.link_enviado_em ? 'Reenviar' : 'Enviar'} pelo WhatsApp para ${esc(primeiroNome(prop.nome))}</button></form>
    <p class="mini">Abre o WhatsApp com a mensagem pronta, marca o item como "Link enviado" e começa a contar os 3 dias úteis para a aprovação.</p>` : '<p class="mini">Vincule um proprietário à unidade para enviar.</p>'}
  </section>
  <section class="cartao">
    <h2>Editar item</h2>
    <form method="post" action="/itens/${it.id}" class="form grade3">
      <label>Categoria<input name="categoria" value="${esc(it.categoria)}" required></label>
      <label>Item<input name="nome" value="${esc(it.nome)}" required></label>
      <label>Quantidade<input name="qtd" value="${esc(it.qtd || '')}"></label>
      <label>Voltagem<select name="voltagem"><option value="">— (não se aplica)</option>${options(VOLTAGENS, it.voltagem)}</select></label>
      <label>Status<select name="status">${options(STATUS_ITEM, it.status)}</select></label>
      <label>Loja<input name="loja" value="${esc(it.loja || '')}"></label>
      <label>Estimado no material (R$)<input name="valor_estimado" value="${it.valor_estimado ? esc(String(it.valor_estimado).replace('.', ',')) : ''}"></label>
      <label>Valor orçado (R$)<input name="valor_orcado" value="${it.valor_orcado ? esc(String(it.valor_orcado).replace('.', ',')) : ''}"></label>
      <label class="largo">Link de compra (pode colar o link inteiro: o painel limpa)<input name="link" value="${esc(it.link || '')}" placeholder="https://"></label>
      <label>Oferta válida até<input name="oferta_ate" type="date" value="${esc(it.oferta_ate || '')}"></label>
      <label>Cupom de desconto<input name="cupom" value="${esc(it.cupom || '')}" placeholder="BLACK10"></label>
      <label class="largo">Dica de compra (o proprietário vê)<input name="dica_compra" value="${esc(it.dica_compra || '')}" placeholder="Pagando no PIX sai 5% mais barato"></label>
      <label>Link enviado em<input name="link_enviado_em" type="date" value="${esc(U.diaDe(it.link_enviado_em) || '')}"></label>
      <label>Comprado em<input name="comprado_em" type="date" value="${esc(it.comprado_em || '')}"></label>
      <label>Valor pago (R$)<input name="valor_pago" value="${it.valor_pago ? esc(String(it.valor_pago).replace('.', ',')) : ''}"></label>
      <label>Forma de pagamento<select name="forma_pagamento"><option value="">—</option>${options(FORMAS_PAGAMENTO, it.forma_pagamento)}</select></label>
      <label>Parcelas no cartão<input name="parcelas_cartao" type="number" min="1" max="24" value="${esc(it.parcelas_cartao || '')}"></label>
      <label>Nº do pedido<input name="numero_pedido" value="${esc(it.numero_pedido || '')}"></label>
      <label>Previsão de entrega<input name="previsao_entrega" type="date" value="${esc(it.previsao_entrega || '')}"></label>
      <label>Entregue em<input name="entregue_em" type="date" value="${esc(it.entregue_em || '')}"></label>
      <label>Montagem / instalação<select name="instalacao">${options(STATUS_INSTALACAO, it.instalacao)}</select></label>
      <label>Quem instala<input name="instalador" value="${esc(it.instalador || '')}"></label>
      <label>Data da instalação<input name="instalacao_data" type="date" value="${esc(it.instalacao_data || '')}"></label>
      <label class="check"><input type="checkbox" name="nf_ok" ${it.nf_ok ? 'checked' : ''}> NF em nome do proprietário conferida</label>
      <label class="largo">Observação interna (o proprietário não vê)<textarea name="obs_interna" rows="2">${esc(it.obs_interna || '')}</textarea></label>
      <div class="acoes-form"><button>Salvar item</button><a class="botao claro" href="/u/${u.id}#itens">← Voltar aos itens</a></div>
    </form>
    <details class="perigo"><summary>Excluir item</summary>
      <form method="post" action="/itens/${it.id}/excluir" class="inline"><label class="check"><input type="checkbox" name="confirmo" required> Confirmo a exclusão de "${esc(it.nome)}"</label><button class="vermelho pequeno">Excluir</button></form>
    </details>
  </section>` : '';

  const anexosHtml = `
  <section class="cartao">
    <h2>Arquivos do item</h2>
    ${anexos.length ? `<ul class="anexos">${anexos.map(a => `<li><a href="/anexos/${a.id}" target="_blank" rel="noopener">${esc(a.tipo)}</a> <span class="mini">${esc(a.nome_original || '')} · ${U.dataHora(a.criado_em)}</span></li>`).join('')}</ul>` : '<p class="mini">Nenhum arquivo.</p>'}
    ${admin ? `<form method="post" action="/itens/${it.id}/anexos" enctype="multipart/form-data" class="inline"><select name="tipo">${options(TIPOS_ANEXO, 'Nota fiscal')}</select><input type="file" name="arquivo" accept="application/pdf,image/*" required><button class="pequeno">Anexar</button></form>` : ''}
  </section>`;

  const histHtml = `
  <section class="cartao">
    <h2>Histórico do item</h2>
    <ul class="historico">${hist.map(h => `<li><span class="mini">${U.dataHora(h.criado_em)} · ${esc(h.quem || 'Sistema')}</span><div>${esc(h.acao)}${h.detalhes ? `<span class="mini"> — ${esc(h.detalhes)}</span>` : ''}</div></li>`).join('') || '<li class="mini">Sem registros.</li>'}</ul>
  </section>`;

  const corpoItem = `
  <p class="trilha"><a class="botao claro pequeno voltar" href="/u/${u.id}#itens">← Voltar aos itens da unidade ${esc(u.numero)}</a>${admin ? ` · <a href="/itens/${it.id}?visao=proprietario">Ver como o proprietário</a>` : ''}</p>
  <section class="cabecalho"><div><p class="sobre">${esc(it.categoria)}</p><h1>${esc(it.nome)}</h1></div></section>
  <div class="duas-colunas">
    <div>${compra}${edicao}${posCompra}</div>
    <div><section class="cartao">${detalhes}</section>${anexosHtml}${histHtml}</div>
  </div>`;
  pagina(req, res, it.nome, verPrevia ? previa(corpoItem, `/itens/${it.id}`) : corpoItem);
});

app.post('/itens/:id', exigirLogin, exigirAdmin, (req, res) => {
  const x = itemComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Item não encontrado.');
  const { it, u } = x;
  const b = req.body;
  const enviadoDia = U.lerData(b.link_enviado_em);
  const novo = {
    categoria: (b.categoria || it.categoria).trim(), nome: (b.nome || it.nome).trim(), qtd: b.qtd || null,
    voltagem: VOLTAGENS.includes(b.voltagem) ? b.voltagem : null,
    status: STATUS_ITEM.includes(b.status) ? b.status : it.status,
    loja: b.loja || null, valor_estimado: U.lerMoeda(b.valor_estimado), valor_orcado: U.lerMoeda(b.valor_orcado), link: U.limparLink(b.link), oferta_ate: U.lerData(b.oferta_ate), cupom: (b.cupom || '').trim() || null, dica_compra: (b.dica_compra || '').trim() || null,
    link_enviado_em: enviadoDia ? (U.diaDe(it.link_enviado_em) === enviadoDia ? it.link_enviado_em : enviadoDia + 'T15:00:00.000Z') : null,
    comprado_em: U.lerData(b.comprado_em), valor_pago: U.lerMoeda(b.valor_pago),
    forma_pagamento: FORMAS_PAGAMENTO.includes(b.forma_pagamento) ? b.forma_pagamento : null,
    parcelas_cartao: b.parcelas_cartao ? Number(b.parcelas_cartao) : null, numero_pedido: b.numero_pedido || null,
    previsao_entrega: U.lerData(b.previsao_entrega), entregue_em: U.lerData(b.entregue_em),
    instalacao: STATUS_INSTALACAO.includes(b.instalacao) ? b.instalacao : it.instalacao,
    instalador: b.instalador || null, instalacao_data: U.lerData(b.instalacao_data), nf_ok: b.nf_ok ? 1 : 0, obs_interna: b.obs_interna || null,
  };
  // Avanços automáticos de status a partir das datas.
  if (novo.status === it.status) {
    if (novo.valor_orcado && novo.link && novo.status === 'A orçar') novo.status = 'Orçado';
    if (novo.valor_pago && !it.valor_pago && ['A orçar', 'Orçado', 'Link enviado', 'Revisar'].includes(novo.status)) novo.status = 'Comprado';
    if (novo.entregue_em && ['A orçar', 'Orçado', 'Link enviado', 'Revisar', 'Comprado'].includes(novo.status)) novo.status = 'Entregue';
    if (novo.status === 'Entregue' && ['Concluída', 'Não precisa'].includes(novo.instalacao)) novo.status = 'Concluído';
  }
  if (novo.status === 'Comprado' && !novo.comprado_em) novo.comprado_em = U.hoje();
  if (novo.instalacao === 'Concluída' && !novo.instalacao_data) novo.instalacao_data = U.hoje();
  const diff = mudancas(it, novo, ['obs_interna']);
  salvarItem(it, novo);
  if (diff.length) registrar(u.id, it.id, req.usuario.id, 'Item atualizado', diff.join('; '));
  res.redirect('/itens/' + it.id + '?msg=salvo');
});

// Se a aba de envio for recarregada (GET), volta para a página certa em vez de dar "página não encontrada".
app.get('/itens/:id/enviar', exigirLogin, (req, res) => res.redirect('/itens/' + Number(req.params.id)));
app.get('/u/:id/enviar-lote', exigirLogin, (req, res) => res.redirect('/u/' + Number(req.params.id) + '#lote'));

app.post('/itens/:id/enviar', exigirLogin, exigirAdmin, (req, res) => {
  const x = itemComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Item não encontrado.');
  const { it, u } = x;
  const prop = u.proprietario_id ? db.prepare('SELECT * FROM usuarios WHERE id = ?').get(u.proprietario_id) : null;
  if (!prop) return erro(req, res, 400, 'Vincule um proprietário à unidade.');
  const novo = { link_enviado_em: U.agora() };
  if (['A orçar', 'Orçado', 'Revisar'].includes(it.status)) novo.status = 'Link enviado';
  salvarItem(it, novo);
  registrar(u.id, it.id, req.usuario.id, it.link_enviado_em ? 'Link reenviado ao proprietário' : 'Link enviado ao proprietário', `${it.loja || ''} ${moeda(it.valor_orcado)}`.trim());
  res.redirect(`https://wa.me/${U.waNumero(prop.whatsapp)}?text=${encodeURIComponent(mensagemWhatsApp(req, { ...it, ...novo }, u, prop))}`);
});

app.post('/itens/:id/comprei', exigirLogin, subir.single('arquivo'), (req, res) => {
  const x = itemComAcesso(req, req.params.id);
  if (!x) { descartar(req); return erro(req, res, 404, 'Item não encontrado.'); }
  const { it, u } = x;
  const b = req.body;
  const valor = U.lerMoeda(b.valor_pago);
  if (valor === null) { descartar(req); return erro(req, res, 400, 'Informe o valor pago.'); }
  const novo = {
    status: 'Comprado', valor_pago: valor, forma_pagamento: FORMAS_PAGAMENTO.includes(b.forma_pagamento) ? b.forma_pagamento : null,
    parcelas_cartao: b.parcelas_cartao ? Number(b.parcelas_cartao) : null, numero_pedido: b.numero_pedido || null,
    previsao_entrega: U.lerData(b.previsao_entrega), comprado_em: U.hoje(),
  };
  const diff = mudancas(it, novo, ['status', 'comprado_em']);
  salvarItem(it, novo);
  registrar(u.id, it.id, req.usuario.id, 'Compra registrada', diff.join('; '));
  guardarAnexo(req, u, it, 'Comprovante de pagamento');
  res.redirect('/itens/' + it.id + '?msg=comprado');
});

app.post('/itens/:id/acompanhar', exigirLogin, subir.single('arquivo'), (req, res) => {
  const x = itemComAcesso(req, req.params.id);
  if (!x) { descartar(req); return erro(req, res, 404, 'Item não encontrado.'); }
  const { it, u } = x;
  const prev = U.lerData(req.body.previsao_entrega);
  if (prev !== it.previsao_entrega) {
    salvarItem(it, { previsao_entrega: prev });
    registrar(u.id, it.id, req.usuario.id, 'Previsão de entrega atualizada', `${data(it.previsao_entrega) || '—'} → ${data(prev) || '—'}`);
  }
  guardarAnexo(req, u, it, req.body.tipo);
  res.redirect('/itens/' + it.id + '?msg=salvo');
});

app.post('/itens/:id/revisar', exigirLogin, (req, res) => {
  const x = itemComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Item não encontrado.');
  const { it, u } = x;
  const msg = String(req.body.msg || '').trim().slice(0, 1000);
  salvarItem(it, { status: 'Revisar', msg_proprietario: msg });
  registrar(u.id, it.id, req.usuario.id, 'Proprietário pediu outra opção', msg);
  res.redirect('/itens/' + it.id + '?msg=revisar');
});

app.post('/itens/:id/anexos', exigirLogin, subir.single('arquivo'), (req, res) => {
  const x = itemComAcesso(req, req.params.id);
  if (!x) { descartar(req); return erro(req, res, 404, 'Item não encontrado.'); }
  if (!guardarAnexo(req, x.u, x.it, req.body.tipo)) return erro(req, res, 400, 'Envie um PDF ou uma imagem de até 15 MB.');
  res.redirect('/itens/' + x.it.id + '?msg=anexo');
});

app.post('/itens/:id/excluir', exigirLogin, exigirAdmin, (req, res) => {
  const x = itemComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Item não encontrado.');
  if (!req.body.confirmo) return res.redirect('/itens/' + x.it.id);
  db.prepare('DELETE FROM itens WHERE id = ?').run(x.it.id);
  registrar(x.u.id, null, req.usuario.id, 'Item excluído', x.it.nome);
  res.redirect('/u/' + x.u.id + '?msg=excluido');
});

app.get('/anexos/:id', exigirLogin, (req, res) => {
  const a = db.prepare('SELECT * FROM anexos WHERE id = ?').get(Number(req.params.id));
  if (!a || !unidadeComAcesso(req, a.unidade_id)) return erro(req, res, 404, 'Arquivo não encontrado.');
  const f = path.join(DATA_DIR, 'anexos', path.basename(a.arquivo));
  if (!fs.existsSync(f)) return erro(req, res, 404, 'Arquivo não encontrado.');
  res.set('Content-Type', a.mime || 'application/octet-stream');
  res.set('Content-Disposition', `inline; filename="${encodeURIComponent(a.nome_original || a.arquivo)}"`);
  res.sendFile(f);
});

app.get('/u/:id/exportar.csv', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const itens = db.prepare('SELECT * FROM itens WHERE unidade_id = ? ORDER BY ordem, id').all(u.id);
  const cols = ['categoria', 'nome', 'qtd', 'voltagem', 'status', 'valor_estimado', 'valor_orcado', 'valor_pago', 'loja', 'link', 'oferta_ate', 'cupom', 'forma_pagamento', 'parcelas_cartao', 'numero_pedido', 'link_enviado_em', 'comprado_em', 'previsao_entrega', 'entregue_em', 'instalacao', 'instalador', 'instalacao_data', 'nf_ok', 'obs_interna'];
  const cel = v => { const s = v === null || v === undefined ? '' : String(v); return /[;"\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  const fmt = (k, v) => ['valor_estimado', 'valor_orcado', 'valor_pago'].includes(k) && v !== null ? String(v).replace('.', ',') : k.endsWith('_em') || k.endsWith('_ate') || k.endsWith('_data') || k === 'previsao_entrega' ? data(v) : k === 'nf_ok' ? (v ? 'sim' : 'não') : v;
  const csv = '﻿' + [cols.map(k => CAMPOS_ITEM[k] || k).join(';'), ...itens.map(i => cols.map(k => cel(fmt(k, i[k]))).join(';'))].join('\r\n');
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="unidade-${u.numero}-itens.csv"`);
  res.send(csv);
});

app.use((err, req, res, next) => {
  console.error(err);
  if (err instanceof multer.MulterError) return erro(req, res, 400, 'Arquivo inválido: envie um PDF ou uma imagem de até 15 MB.');
  erro(req, res, 500, 'Algo deu errado. Tente de novo.');
});
app.post('/u/:id/reembolsos', exigirLogin, exigirAdmin, (req, res) => {
  const u = unidadeComAcesso(req, req.params.id);
  if (!u) return erro(req, res, 404, 'Unidade não encontrada.');
  const ids = [].concat(req.body.itens || []).map(Number).filter(Boolean);
  const itens = ids.map(id => db.prepare('SELECT * FROM itens WHERE id = ? AND unidade_id = ?').get(id, u.id))
    .filter(i => i && ITENS_COMPRADOS.includes(i.status) && i.valor_pago > 0 && !i.reembolso_id);
  if (!itens.length) return res.redirect('/u/' + u.id + '#reembolsos');
  const total = Math.round(itens.reduce((a, i) => a + i.valor_pago, 0) * 100) / 100;
  const numero = (db.prepare('SELECT MAX(numero) m FROM reembolsos WHERE unidade_id = ?').get(u.id).m || 0) + 1;
  const rid = Number(db.prepare('INSERT INTO reembolsos (unidade_id, numero, total, vencimento, criado_por, criado_em) VALUES (?,?,?,?,?,?)')
    .run(u.id, numero, total, U.addDiasUteis(U.hoje(), 3), req.usuario.id, U.agora()).lastInsertRowid);
  itens.forEach(i => db.prepare('UPDATE itens SET reembolso_id = ? WHERE id = ?').run(rid, i.id));
  registrar(u.id, null, req.usuario.id, `Reembolso nº ${u.numero}-${String(numero).padStart(2, '0')} criado`, `${itens.map(i => i.nome).join(', ')} · ${moeda(total)}`);
  res.redirect('/reembolsos/' + rid + '?msg=reembolso');
});

app.get('/reembolsos/:id', exigirLogin, (req, res) => {
  const x = reembolsoComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Reembolso não encontrado.');
  const { rb, u } = x;
  const verPrevia = ehPrevia(req);
  const admin = ehAdmin(req) && !verPrevia;
  const prop = u.proprietario_id ? db.prepare('SELECT * FROM usuarios WHERE id = ?').get(u.proprietario_id) : null;
  const itens = db.prepare('SELECT * FROM itens WHERE reembolso_id = ? ORDER BY ordem, id').all(rb.id);
  const anexosItens = itens.length ? db.prepare(`SELECT * FROM anexos WHERE item_id IN (${itens.map(() => '?').join(',')}) ORDER BY id`).all(...itens.map(i => i.id)) : [];
  const comprovantes = db.prepare('SELECT * FROM anexos WHERE reembolso_id = ? ORDER BY id DESC').all(rb.id);
  const cod = codigoReembolso(u, rb);
  const aberto = ['Aguardando pagamento', 'Pagamento informado'].includes(rb.status);

  const linhas = itens.map(i => {
    const arqs = anexosItens.filter(a => a.item_id === i.id);
    return `<tr><td><a href="/itens/${i.id}">${esc(i.nome)}</a>${i.voltagem ? ` <span class="mini">${esc(i.voltagem)}</span>` : ''}<div class="mini">${esc(i.loja || '')}${i.numero_pedido ? ' · pedido ' + esc(i.numero_pedido) : ''}</div></td>
      <td>${data(i.comprado_em)}</td><td>${esc(i.forma_pagamento || '—')}${i.parcelas_cartao ? ` ${i.parcelas_cartao}x` : ''}</td>
      <td class="num">${moeda(i.valor_estimado)}</td><td class="num">${moeda(i.valor_pago)} ${difEstimado(i)}</td>
      <td>${arqs.length ? arqs.map(a => `<a href="/anexos/${a.id}" target="_blank" rel="noopener">${esc(a.tipo)}</a>`).join('<br>') : '<span class="mini">—</span>'}</td></tr>`;
  }).join('');

  const corpo = `
  <p class="trilha nao-imprimir"><a class="botao claro pequeno voltar" href="/u/${u.id}#reembolsos">← Voltar à unidade ${esc(u.numero)}</a>${admin ? ` · <a href="/reembolsos/${rb.id}?visao=proprietario">Ver como o proprietário</a>` : ''}</p>
  <section class="cartao demonstrativo">
    <div class="demo-topo">
      <img src="/public/logo-stay22-marrom.png" alt="Stay22" class="demo-logo">
      <div class="demo-id"><span class="mini">Demonstrativo de reembolso</span><strong>Nº ${esc(cod)}</strong><span class="mini">emitido em ${data(rb.criado_em)}</span>${pillReembolso(rb)}</div>
    </div>
    <div class="demo-partes">
      <div><span class="mini">Proprietário</span><strong>${esc(prop ? prop.nome : '—')}</strong><span>${esc(u.edificio || '')} · Unidade ${esc(u.numero)}</span></div>
      <div><span class="mini">Prestadora</span><strong>STAY 22 LTDA</strong><span>CNPJ 62.746.553/0001-45</span></div>
    </div>
    <p class="mini">Compras da implantação feitas pela Stay22 em nome do proprietário, com notas fiscais e comprovantes, conforme a cláusula 5.2 do Contrato de Implantação.</p>
    <div class="tabela-rolagem"><table class="tabela"><thead><tr><th>Item</th><th>Compra</th><th>Pagamento</th><th>Estimado</th><th>Pago</th><th>Comprovantes</th></tr></thead><tbody>${linhas}</tbody>
    <tfoot><tr><td colspan="4"><strong>Total a reembolsar</strong></td><td class="num"><strong>${moeda(rb.total)}</strong></td><td></td></tr></tfoot></table></div>
    <div class="demo-pix">
      <div><span class="mini">Vencimento</span><strong>${data(rb.vencimento) || '—'}</strong></div>
      <div><span class="mini">PIX · ${esc(PIX_TIPO)}</span><strong>${esc(PIX_CHAVE)}</strong><button type="button" class="copiar pequeno claro nao-imprimir" data-copiar="${esc(PIX_CHAVE.replace(/\D/g, ''))}">Copiar chave</button></div>
      <div><span class="mini">Favorecido</span><strong>${esc(PIX_FAVORECIDO)}</strong></div>
      <div><span class="mini">Valor</span><strong>${moeda(rb.total)}</strong><button type="button" class="copiar pequeno claro nao-imprimir" data-copiar="${esc(rb.total.toFixed(2).replace('.', ','))}">Copiar valor</button></div>
    </div>
    ${rb.pago_em ? `<p class="pago-em">Pagamento confirmado em ${data(rb.pago_em)}.</p>` : rb.informado_em ? `<p class="mini">Pagamento informado pelo proprietário em ${U.dataHora(rb.informado_em)}.</p>` : ''}
    ${rb.obs ? `<p class="mini">${esc(rb.obs)}</p>` : ''}
    <p class="nao-imprimir"><button type="button" class="claro" data-imprimir>Imprimir / salvar em PDF</button></p>
  </section>

  ${comprovantes.length ? `<section class="cartao"><h2>Comprovantes do reembolso</h2><ul class="anexos">${comprovantes.map(a => `<li><a href="/anexos/${a.id}" target="_blank" rel="noopener">${esc(a.tipo)}</a> <span class="mini">${esc(a.nome_original || '')} · ${U.dataHora(a.criado_em)}</span></li>`).join('')}</ul></section>` : ''}

  ${!admin && !verPrevia && rb.status === 'Aguardando pagamento' ? `
  <section class="cartao destaque nao-imprimir">
    <h2>Já fez o PIX? Informe aqui</h2>
    <form method="post" action="/reembolsos/${rb.id}/informar" enctype="multipart/form-data" class="form">
      <label>Comprovante do PIX (PDF ou foto)<input type="file" name="arquivo" accept="application/pdf,image/*" required></label>
      <button>Informar pagamento</button>
    </form>
  </section>` : ''}

  ${admin ? `
  <section class="cartao nao-imprimir">
    <h2>Ações da equipe</h2>
    ${aberto && prop ? `<form method="post" action="/reembolsos/${rb.id}/enviar" target="_blank" class="inline"><button class="whatsapp">${rb.enviado_em ? 'Reenviar' : 'Enviar'} pelo WhatsApp para ${esc(primeiroNome(prop.nome))}</button></form>
    <p class="mini">${rb.enviado_em ? `Enviado em ${U.dataHora(rb.enviado_em)}. ` : ''}Abre o WhatsApp com a mensagem pronta: itens, total, vencimento, chave PIX e o link deste demonstrativo.</p>` : ''}
    ${aberto ? `<form method="post" action="/reembolsos/${rb.id}/confirmar" enctype="multipart/form-data" class="form grade3">
      <label>Pago em<input type="date" name="pago_em" value="${U.hoje()}" required></label>
      <label class="largo">Comprovante (opcional)<input type="file" name="arquivo" accept="application/pdf,image/*"></label>
      <button>Confirmar pagamento recebido</button>
    </form>` : ''}
    ${aberto ? `<form method="post" action="/reembolsos/${rb.id}/editar" class="form grade2">
      <label>Vencimento<input type="date" name="vencimento" value="${esc(rb.vencimento || '')}"></label>
      <label>Observação (aparece no demonstrativo)<input name="obs" value="${esc(rb.obs || '')}"></label>
      <button class="claro">Salvar</button>
    </form>
    <details class="perigo"><summary>Cancelar demonstrativo</summary>
      <form method="post" action="/reembolsos/${rb.id}/cancelar" class="inline"><label class="check"><input type="checkbox" name="confirmo" required> Os itens voltam para "compras ainda não cobradas"</label><button class="vermelho pequeno">Cancelar</button></form>
    </details>` : ''}
  </section>` : ''}`;
  pagina(req, res, `Reembolso ${cod}`, verPrevia ? previa(corpo, `/reembolsos/${rb.id}`) : corpo);
});

app.post('/reembolsos/:id/enviar', exigirLogin, exigirAdmin, (req, res) => {
  const x = reembolsoComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Reembolso não encontrado.');
  const { rb, u } = x;
  const prop = u.proprietario_id ? db.prepare('SELECT * FROM usuarios WHERE id = ?').get(u.proprietario_id) : null;
  if (!prop) return erro(req, res, 400, 'Vincule um proprietário à unidade.');
  const itens = db.prepare('SELECT * FROM itens WHERE reembolso_id = ? ORDER BY ordem, id').all(rb.id);
  db.prepare('UPDATE reembolsos SET enviado_em = ? WHERE id = ?').run(U.agora(), rb.id);
  registrar(u.id, null, req.usuario.id, `Reembolso nº ${codigoReembolso(u, rb)} ${rb.enviado_em ? 'reenviado' : 'enviado'} ao proprietário`, moeda(rb.total));
  res.redirect(`https://wa.me/${U.waNumero(prop.whatsapp)}?text=${encodeURIComponent(mensagemReembolso(req, u, rb, itens, prop))}`);
});
app.get('/reembolsos/:id/enviar', exigirLogin, (req, res) => res.redirect('/reembolsos/' + Number(req.params.id)));

function anexarReembolso(req, u, rb, tipo) {
  if (!req.file) return false;
  db.prepare('INSERT INTO anexos (unidade_id, item_id, reembolso_id, tipo, arquivo, nome_original, mime, enviado_por, criado_em) VALUES (?,?,?,?,?,?,?,?,?)')
    .run(u.id, null, rb.id, tipo, req.file.filename, String(req.file.originalname || '').slice(0, 120), req.file.mimetype, req.usuario.id, U.agora());
  return true;
}

app.post('/reembolsos/:id/informar', exigirLogin, subir.single('arquivo'), (req, res) => {
  const x = reembolsoComAcesso(req, req.params.id);
  if (!x) { descartar(req); return erro(req, res, 404, 'Reembolso não encontrado.'); }
  const { rb, u } = x;
  if (rb.status !== 'Aguardando pagamento') { descartar(req); return res.redirect('/reembolsos/' + rb.id); }
  if (!anexarReembolso(req, u, rb, 'Comprovante de reembolso')) return erro(req, res, 400, 'Anexe o comprovante do PIX (PDF ou imagem de até 15 MB).');
  db.prepare("UPDATE reembolsos SET status = 'Pagamento informado', informado_em = ? WHERE id = ?").run(U.agora(), rb.id);
  registrar(u.id, null, req.usuario.id, `Reembolso nº ${codigoReembolso(u, rb)}: pagamento informado pelo proprietário`, moeda(rb.total));
  res.redirect('/reembolsos/' + rb.id + '?msg=informado');
});

app.post('/reembolsos/:id/confirmar', exigirLogin, exigirAdmin, subir.single('arquivo'), (req, res) => {
  const x = reembolsoComAcesso(req, req.params.id);
  if (!x) { descartar(req); return erro(req, res, 404, 'Reembolso não encontrado.'); }
  const { rb, u } = x;
  const dia = U.lerData(req.body.pago_em) || U.hoje();
  anexarReembolso(req, u, rb, 'Comprovante de reembolso');
  db.prepare("UPDATE reembolsos SET status = 'Pago', pago_em = ? WHERE id = ?").run(dia, rb.id);
  registrar(u.id, null, req.usuario.id, `Reembolso nº ${codigoReembolso(u, rb)} pago`, `${moeda(rb.total)} em ${data(dia)}`);
  res.redirect('/reembolsos/' + rb.id + '?msg=confirmado');
});

app.post('/reembolsos/:id/editar', exigirLogin, exigirAdmin, (req, res) => {
  const x = reembolsoComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Reembolso não encontrado.');
  const { rb, u } = x;
  const venc = U.lerData(req.body.vencimento);
  const obs = String(req.body.obs || '').trim().slice(0, 500) || null;
  db.prepare('UPDATE reembolsos SET vencimento = ?, obs = ? WHERE id = ?').run(venc, obs, rb.id);
  if (venc !== rb.vencimento) registrar(u.id, null, req.usuario.id, `Reembolso nº ${codigoReembolso(u, rb)}: vencimento alterado`, `${data(rb.vencimento) || '—'} → ${data(venc) || '—'}`);
  res.redirect('/reembolsos/' + rb.id + '?msg=salvo');
});

app.post('/reembolsos/:id/cancelar', exigirLogin, exigirAdmin, (req, res) => {
  const x = reembolsoComAcesso(req, req.params.id);
  if (!x) return erro(req, res, 404, 'Reembolso não encontrado.');
  const { rb, u } = x;
  if (!req.body.confirmo) return res.redirect('/reembolsos/' + rb.id);
  db.prepare("UPDATE reembolsos SET status = 'Cancelado' WHERE id = ?").run(rb.id);
  db.prepare('UPDATE itens SET reembolso_id = NULL WHERE reembolso_id = ?').run(rb.id);
  registrar(u.id, null, req.usuario.id, `Reembolso nº ${codigoReembolso(u, rb)} cancelado`, moeda(rb.total));
  res.redirect('/u/' + u.id + '?msg=salvo#reembolsos');
});

app.use((req, res) => erro(req, res, 404, 'Página não encontrada.'));

const PORTA = process.env.PORT || 3000;
const servidor = app.listen(PORTA, () => console.log('Painel Stay22 na porta ' + PORTA + ' · dados em ' + DATA_DIR));

// Desligamento normal (o Railway envia SIGTERM ao publicar uma versão nova): fecha tudo e sai sem erro.
function desligar(sinal) {
  console.log(`Recebido ${sinal}: encerrando o painel normalmente.`);
  servidor.close(() => { try { db.close(); } catch (_) {} process.exit(0); });
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGTERM', () => desligar('SIGTERM'));
process.on('SIGINT', () => desligar('SIGINT'));
