// Estas pruebas solo se ejecutan sobre una base local terminada en _test.
const assert = require('node:assert/strict');
const { test, after, before } = require('node:test');
const crypto = require('node:crypto');
const OTP = require('otpauth');
require('dotenv').config({ quiet: true });
assert(
  ['localhost', '127.0.0.1'].includes(process.env.DB_HOST) &&
    /_test$/.test(process.env.DB_NAME) &&
    process.env.NODE_ENV !== 'production',
  'Solo se admite MySQL local de prueba.',
);
const suffix = crypto.randomBytes(5).toString('hex');
const admin = 'a' + suffix,
  user = 'u' + suffix,
  lector = 'r' + suffix;
const password = crypto.randomBytes(24).toString('base64url');
const otp = new OTP.TOTP({ secret: new OTP.Secret({ size: 20 }) });
Object.assign(process.env, {
  NODE_ENV: 'test',
  SESSION_SECRET: crypto.randomBytes(32).toString('hex'),
  ADMIN_TOTP_JSON: JSON.stringify({ [admin]: otp.secret.base32 }),
  FRONTEND_URL: 'http://localhost:3000',
  ADMIN_EMAIL: '',
  DRIVE_FOLDER_ID: 'simulada',
});
const { pool } = require('../config/db');
const mail = require('../services/correo');
// Ninguna prueba debe consultar el Drive real.
const driveLocal = { files: {} };
require('../services/drive').crearClienteDrive = () => driveLocal;
const { autorizar } = require('../routes/drive.routes');
const messages = [];
const recipients = [];
mail.enviarCorreo = async (a, b, txt) => {
  messages.push(txt);
  recipients.push(a);
  return { ok: true };
};
const app = require('../server');
const hash = require('../services/tokens').hashearClaveParaBase;
let server, base;
const root = { cookie: '' },
  op = { cookie: '' },
  reader = { cookie: '' };
async function api(client, method, path, body, expected = 200, protect = true) {
  const headers = { cookie: client.cookie || '', origin: process.env.FRONTEND_URL };
  if (method !== 'GET' && protect) {
    headers['x-gd-csrf'] = (await (await fetch(base + '/api/auth/csrf', { headers })).json()).csrf;
  }
  if (body) headers['content-type'] = 'application/json';
  const resp = await fetch(base + path, {
    method,
    headers,
    redirect: 'manual',
    body: body ? JSON.stringify(body) : undefined,
  });
  if (resp.headers.has('set-cookie')) client.cookie = resp.headers.get('set-cookie').split(';')[0];
  const data = await resp.json().catch(() => ({}));
  assert.equal(resp.status, expected, method + ' ' + path + ' ' + (data.mensaje || ''));
  return data;
}
const login = (client, usuario, contrasena = password, codigo, expected = 200) =>
  api(client, 'POST', '/api/usuarios/login', { usuario, contrasena, codigo }, expected);
before(async () => {
  const h = await hash(password);
  await pool.execute(
    "INSERT INTO usuarios(usuario_cedula,correo,contrasena,rol,activo,debe_cambiar_clave) VALUES (?,?,?,'administrador',1,0)",
    [admin, admin + '@example.invalid', h],
  );
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', resolve);
  });
  base = 'http://127.0.0.1:' + server.address().port;
});
after(async () => {
  if (server) server.close();
  const ids = [user, admin, lector, 'qr' + suffix, 'aux' + suffix, 'remoto' + suffix, 'invitado' + suffix];
  await pool.query('DELETE FROM gd_autenticadores WHERE uid IN(SELECT id FROM usuarios WHERE usuario_cedula IN (?))', [ids]);
  await pool.query('DELETE FROM gd_sesiones WHERE uid IN(SELECT id FROM usuarios WHERE usuario_cedula IN (?))', [
    ids,
  ]);
  await pool.query('DELETE FROM documentos WHERE usuario_indexo IN (?)', [ids]);
  await pool.query('DELETE FROM gd_mfa WHERE uid IN(SELECT id FROM usuarios WHERE usuario_cedula IN (?))', [ids]);
  await pool.query('DELETE FROM usuarios WHERE usuario_cedula IN (?)', [ids]);
  await pool.query('DELETE FROM gd_invitaciones WHERE usuario IN (?)', [ids]);
  await pool.query('DELETE FROM control_tiempos WHERE fecha_turno=?', [suffix]);
  await pool.end();
});
test('Vistas privadas, origen y sesión anónima', async () => {
  for (const p of ['inicio', 'reporte', 'busqueda', 'control-tiempos'])
    await api({}, 'GET', '/' + p + '.html', null, 303);
  await api({}, 'GET', '/api/clientes', null, 401);
  await api({}, 'POST', '/api/auth/logout', {}, 403, false);
  const token = await api({}, 'GET', '/api/auth/csrf');
  const resp = await fetch(base + '/api/auth/logout', {
    method: 'POST',
    headers: { origin: 'https://example.invalid', 'x-gd-csrf': token.csrf },
  });
  assert.equal(resp.status, 403);
});
test('Segundo factor obligatorio y código de un uso', async () => {
  await login({}, admin, password, '', 401);
  const code = otp.generate();
  await login(root, admin, password, code);
  await login({}, admin, password, code, 401);
  for (const p of ['inicio', 'reporte', 'busqueda', 'control-tiempos']) await api(root, 'GET', '/' + p + '.html');
});
test('Alta, primer ingreso y revocación después de cambiar la clave', async () => {
  await api(root, 'POST', '/api/usuarios', { usuario: user, contrasena: password, rol: 'usuario' }, 201);
  const initial = await login(op, user);
  assert(initial.debeCambiarClave);
  await api(op, 'GET', '/api/clientes', null, 403);
  const previous = { ...op };
  await api(op, 'POST', '/api/usuarios/cambiar-clave', { claveActual: password, nuevaClave: password + '-2' });
  await api(previous, 'GET', '/api/auth/sesion', null, 401);
  await login(op, user, password + '-2');
});
test('Registro, aprobación y activación sin enviar claves', async () => {
  const body = { correo: lector + '@example.invalid', rol: 'lector' };
  const pending = await api({}, 'POST', '/api/usuarios/registro', body);
  assert(!pending.token);
  assert.equal(messages.length, 0);
  await api(op, 'GET', '/api/usuarios/solicitudes', null, 403);
  const { solicitudes } = await api(root, 'GET', '/api/usuarios/solicitudes');
  const { solicitudId } = solicitudes.find(x => x.correo === body.correo);
  await api(root, 'POST', '/api/usuarios/aprobar', { solicitudId, usuario: lector });
  assert.deepEqual(recipients, [body.correo]);
  const activation = { token: messages[0].split('#activarToken=')[1], nuevaClave: password };
  await api({}, 'POST', '/api/usuarios/activar', activation);
  await api({}, 'POST', '/api/usuarios/activar', activation, 410);
  assert(!messages.join('').includes(password));
  await login(reader, lector);
});
test('Separación por propietario, control de lectura y contador', async () => {
  const doc = { nombreCliente: 'Ejemplo ficticio', nroContrato: suffix, usuarioIndexo: admin };
  const r = await api(op, 'POST', '/api/clientes', doc);
  assert.equal(r.contador_si, 1);
  const entries = await api(op, 'GET', '/api/clientes');
  assert.equal(entries[0].usuarioIndexo, user);
  assert.match(entries[0].horaRegistro, /^\d{2}:\d{2}:\d{2}$/);
  assert.equal(entries[0].hora_registro, entries[0].horaRegistro);
  assert.equal(entries[0].fechaCreacion, entries[0].fecha_creacion);
  assert.equal(entries[0].fechaCreacion.slice(11, 19), entries[0].horaRegistro);
  assert.deepEqual(await api(reader, 'GET', '/api/clientes'), []);
  await api(reader, 'GET', '/api/control-tiempos', null, 403);
  await api(reader, 'GET', '/inicio.html', null, 303);
  await api(reader, 'POST', '/api/clientes', doc, 403);
  await api(op, 'PUT', '/api/clientes/' + r.id, doc);
  await api(op, 'DELETE', '/api/clientes/' + r.id);
  assert.equal((await api(op, 'GET', '/api/usuarios/contador-si')).contador_si, 0);
});
test('Tiempos compartidos, solo el administrador elimina', async () => {
  const data = { fechaTurno: suffix, cantidad2: 1 };
  await api(op, 'POST', '/api/control-tiempos', data);
  const r = await api(op, 'POST', '/api/control-tiempos', data);
  assert.equal(r.registro.cantidad_2, 2);
  await api(op, 'DELETE', '/api/control-tiempos/por-fecha', data, 403);
  await api(root, 'DELETE', '/api/control-tiempos/por-fecha', data);
});
test('Drive simulado permite PDF de la raíz y exige destino autorizado', async () => {
  const files = {
    doc: { parents: ['simulada'], mimeType: 'application/pdf', size: 12 },
    link: {
      parents: ['simulada'],
      mimeType: 'application/vnd.google-apps.shortcut',
      shortcutDetails: { targetId: 'doc' },
    },
  };
  const drive = {
    files: { get: async ({ fileId }) => ({ data: { id: fileId, trashed: false, ...files[fileId] } }) },
  };
  assert.equal(await autorizar(drive, 'link'), 'doc');
  files.doc.parents = [];
  await assert.rejects(autorizar(drive, 'link'), { status: 403 });
});
test('Drive comprueba la subcarpeta paginada, filtra los PDF y conserva el límite de un nivel', async () => {
  const carpeta = { id: 'sub_1', name: 'Carpeta', mimeType: 'application/vnd.google-apps.folder' };
  const pdf = { id: 'doc', name: 'doc.pdf', mimeType: 'application/pdf' };
  const externo = { ...carpeta, id: 'nieto' };
  driveLocal.files.list = async ({ q, pageToken }) => {
    assert.match(q, /trashed\s*=\s*false/);
    if (q.startsWith("'simulada' in parents")) {
      if (!pageToken) return { data: { files: [], nextPageToken: 'siguiente' } };
      assert.equal(pageToken, 'siguiente');
      return { data: { files: [carpeta] } };
    }
    assert.ok(q.startsWith("'sub_1' in parents"));
    return { data: { files: [pdf, externo] } };
  };
  driveLocal.files.get = async ({ fileId }) => {
    assert.equal(fileId, 'doc');
    return { data: { ...pdf, size: 100, parents: ['sub_1'], trashed: false } };
  };
  assert.deepEqual((await api(op, 'GET', '/api/drive/listar')).files, [carpeta]);
  for (const ruta of ['listar/sub_1', 'listar?folder=sub_1', 'pdfs/sub_1', 'pdfs?folder=sub_1'])
    assert.deepEqual((await api(op, 'GET', '/api/drive/' + ruta)).files, [pdf]);
  assert.equal(await autorizar(driveLocal, 'doc'), 'doc');
  await api(op, 'GET', '/api/drive/listar/nieto', null, 403);
  await api(reader, 'GET', '/api/drive/listar', null, 403);
  await api({}, 'GET', '/api/drive/listar', null, 401);
  driveLocal.files.list = async () => ({ data: { files: [] } });
  await assert.rejects(autorizar(driveLocal, 'doc'), { status: 403 });
});
test('Descarga desde un listado vigente aunque falte parents y respeta restricciones de Drive', async () => {
  const body = Buffer.from('%PDF-1.7\n%%EOF');
  const f = { id: 'archivo', mimeType: 'application/pdf', size: body.length, capabilities: { canDownload: true } };
  let lecturas = 0;
  let existe = true;
  driveLocal.files.list = async ({ q }) => {
    assert.match(q, /'simulada' in parents and trashed = false/);
    return { data: { files: existe ? [f] : [] } };
  };
  driveLocal.files.get = async ({ fileId, alt }) => {
    assert.equal(fileId, f.id);
    assert.equal(alt, 'media');
    lecturas++;
    return { data: require('node:stream').Readable.from([body]) };
  };
  const path = '/api/drive/archivo/raiz/archivo';
  const r = await fetch(base + path, { headers: { cookie: op.cookie } });
  assert.equal(r.status, 200);
  assert.deepEqual(Buffer.from(await r.arrayBuffer()), body);
  f.capabilities.canDownload = false;
  assert.equal((await api(op, 'GET', path, null, 403)).motivo, 'DESCARGA_RESTRINGIDA');
  existe = false;
  await api(op, 'GET', path, null, 403);
  await api(op, 'GET', '/api/drive/archivo/otra/archivo', null, 403);
  assert.equal(lecturas, 1);
});
test('El borrador pertenece al PDF activo y solo se elimina al confirmar la indexación', async () => {
  const path = '/api/indexamiento/estado';
  const cola = [{ nombre: 'uno.pdf' }, { nombre: 'dos.pdf' }];
  const borrador = { _pdf: 'uno.pdf', fechaContrato: '2026-12-16', obsHojas: 'Ejemplo' };
  const datos = { cola, documentoActivo: 'uno.pdf', borrador };
  await api(op, 'PUT', path, { ...datos, documentoActivo: 'dos.pdf' });
  assert.deepEqual((await api(op, 'GET', path)).estado.borrador, {});
  await api(op, 'PUT', path, datos);
  const doc = { idUnicoFila: suffix + '-cola', documentoOrigen: 'uno.pdf', nombreCliente: 'Ejemplo' };
  await api(op, 'POST', '/api/clientes', doc, 400);
  assert.deepEqual((await api(op, 'GET', path)).estado.borrador, borrador);
  await api(op, 'POST', '/api/clientes', { ...doc, nroContrato: suffix + '-cola' });
  const siguiente = (await api(op, 'GET', path)).estado;
  assert.equal(siguiente.documentoActivo, 'dos.pdf');
  assert.equal(siguiente.cola.length, 1);
  assert.deepEqual(siguiente.borrador, {});
  await api(op, 'DELETE', path);
});
test('Aislamiento de la cola, purga en cierre y caducidad', async () => {
  const pdf = 'data:application/pdf;base64,' + Buffer.from('%PDF-1.7\n%%EOF').toString('base64');
  const path = '/api/indexamiento/estado';
  await api(op, 'PUT', path, { cola: [{ nombre: 'prueba.pdf', pdfDataUrl: pdf }] });
  assert.equal((await api(op, 'GET', path)).estado.cola.length, 1);
  assert.equal((await api(root, 'GET', path)).estado.cola.length, 0);
  const doc = {
    nombreCliente: 'Temporal',
    nroContrato: suffix,
    idUnicoFila: suffix,
    documentoOrigen: 'prueba.pdf',
  };
  const result = await api(op, 'POST', '/api/clientes', doc);
  assert(result.vista);
  assert.equal((await api(op, 'POST', '/api/clientes', doc)).id, result.id);
  await api(op, 'GET', '/api/reportes/' + result.id + '/pdf');
  await api(root, 'GET', '/api/reportes/' + result.id + '/pdf', null, 404);
  const prev = { ...op };
  await api(op, 'POST', '/api/auth/logout');
  await api(prev, 'GET', path, null, 401);
  const [[r]] = await pool.execute('SELECT count(*) AS n FROM gd_cola WHERE sid=?', [
    require('../services/tokens').digest(prev.cookie.split('=')[1]),
  ]);
  assert.equal(r.n, 0);
  await pool.execute(
    'UPDATE gd_sesiones SET ultimo=UTC_TIMESTAMP()-INTERVAL 31 MINUTE WHERE uid=(SELECT id FROM usuarios WHERE usuario_cedula=?)',
    [lector],
  );
  await api(reader, 'GET', '/api/auth/sesion', null, 401);
});

test('Rechazo desde el panel sin enviar correo al administrador ni al solicitante', async () => {
  const correo = 'rechazo' + suffix + '@example.invalid';
  const antes = messages.length;
  await api({}, 'POST', '/api/usuarios/registro', { correo });
  const buscar = async () => (await api(root, 'GET', '/api/usuarios/solicitudes')).solicitudes.find(x => x.correo === correo);
  const { solicitudId } = await buscar();
  await api(root, 'POST', '/api/usuarios/rechazar', { solicitudId });
  assert.equal(await buscar(), undefined);
  assert.equal(messages.length, antes);
});

test('Invitación directa y activación de usuario operativo', async () => {
  const usuario = 'invitado' + suffix;
  const correo = usuario + '@example.invalid';
  await api(root, 'POST', '/api/usuarios/invitar', { usuario, rol: 'usuario', correo });
  assert.equal(recipients.at(-1), correo);
  const token = messages.at(-1).split('#activarToken=')[1];
  await api({}, 'POST', '/api/usuarios/activar', { token, nuevaClave: password });
  assert.equal((await login({}, usuario)).rol, 'usuario');
});

test('Invitación remota sin secreto por correo, enlace de un uso y QR privado', async (t) => {
  const QR = require('qrcode-terminal/vendor/QRCode');
  const add = t.mock.method(QR.prototype, 'addData');
  const usuario = 'remoto' + suffix;
  const correo = usuario + '@example.invalid';
  const contrasena = crypto.randomBytes(24).toString('base64url');
  const body = { usuario, correo, contrasena, rol: 'administrador', claveAdmin: password, enviarCorreo: true };
  const out = await api(root, 'POST', '/api/usuarios', body, 202);
  assert.equal(out.status, 'invitado');
  assert(!out.ticket && !out.qr);
  assert.equal(recipients.at(-1), correo);
  const email = messages.at(-1);
  assert(!email.includes(contrasena) && !email.includes(password) && !email.includes('otpauth:'));
  const ticket = email.split('#altaAdmin=')[1];
  const abrir = (clave, estado) => api({}, 'POST', '/api/usuarios/alta/abrir', { ticket, clave }, estado);
  await abrir('', 400);
  const alta = await abrir(contrasena, 200);
  await abrir(contrasena, 400);
  assert(alta.qr.length > 20);
  const otpNueva = OTP.URI.parse(add.mock.calls.at(-1).arguments[0]);
  assert(!email.includes(otpNueva.secret.base32));
  const confirmar = (codigo, estado) => api({}, 'POST', '/api/usuarios/alta/vincular', { ticket: alta.ticket, codigo }, estado);
  await confirmar('a', 422);
  const codigo = otpNueva.generate();
  const cuenta = await confirmar(codigo, 201);
  await confirmar(codigo, 409);
  await login({}, usuario, contrasena, codigo, 401);
  assert((await login({}, usuario, contrasena, otpNueva.generate({timestamp: Date.now()+30000}))).debeCambiarClave);
  await api(root, 'DELETE', '/api/usuarios/' + cuenta.id, null, 200);
});

test('Alta de administrador con QR, cancelación, caducidad y acceso con el nuevo factor', async (t) => {
  const QR = require('qrcode-terminal/vendor/QRCode');
  const add = t.mock.method(QR.prototype, 'addData');
  const usuario = 'qr' + suffix;
  const clave = crypto.randomBytes(24).toString('base64url');
  const body = { usuario, contrasena: clave, rol: 'administrador', claveAdmin: password };
  const crear = (status = 202) => api(root, 'POST', '/api/usuarios', body, status);
  const confirmar = (ticket, codigo, status) =>
    api(root, 'POST', '/api/usuarios/alta/confirmar', { ticket, codigo }, status);
  const existe = async () => (await pool.execute('SELECT id FROM usuarios WHERE usuario_cedula=?', [usuario]))[0].length;
  const otro = { cookie: '' };
  await api(otro, 'POST', '/api/usuarios', body, 401);
  await api(root, 'POST', '/api/usuarios', { ...body, claveAdmin: '' }, 403);
  const primera = await crear();
  assert.equal(await existe(), 0);
  assert(primera.qr.length > 20 && primera.qr.every((f) => /^[01]+$/.test(f) && f.length === primera.qr.length));
  await api(root, 'POST', '/api/usuarios/alta/cancelar', { ticket: primera.ticket }, 204);
  await confirmar(primera.ticket, '', 409);
  const vieja = await crear();
  await pool.execute('UPDATE gd_altas_admin SET vence=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE referencia=?',
    [require('../services/tokens').digest(vieja.ticket)]);
  await confirmar(vieja.ticket, '', 409);
  const limitada = await crear();
  for (let i = 0; i < 5; i++) await confirmar(limitada.ticket, 'x', i < 4 ? 422 : 409);
  assert.equal(await existe(), 0);
  const alta = await crear();
  const appOtp = OTP.URI.parse(add.mock.calls.at(-1).arguments[0]);
  assert.equal(appOtp.label, usuario);
  assert(!JSON.stringify(alta).includes(appOtp.secret.base32));
  const codigo = appOtp.generate();
  await confirmar(alta.ticket, codigo, 201);
  await confirmar(alta.ticket, codigo, 409);
  assert.equal(await existe(), 1);
  const [[a]] = await pool.execute(
    'SELECT a.secreto FROM gd_autenticadores a JOIN usuarios u ON u.id=a.uid WHERE u.usuario_cedula=?', [usuario]);
  assert(!a.secreto.includes(appOtp.secret.base32));
  await login(otro, usuario, clave, '', 401);
  await login(otro, usuario, clave, codigo, 401);
  const siguiente = appOtp.generate({ timestamp: Date.now() + 30000 });
  assert((await login(otro, usuario, clave, siguiente)).debeCambiarClave);
  await api(otro, 'GET', '/api/usuarios', null, 403);
  const tercero = 'aux' + suffix;
  await pool.execute(
    "INSERT INTO usuarios(usuario_cedula,correo,contrasena,rol,activo) VALUES (?,?,?,'administrador',1)",
    [tercero, tercero + '@example.invalid', await hash(password)]);
  const lleno = await api(root, 'POST', '/api/usuarios', { ...body, usuario: 'extra' + suffix }, 409);
  assert.match(lleno.mensaje, /tres administradores/);
});
