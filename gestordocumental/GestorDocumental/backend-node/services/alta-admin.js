'use strict';
const crypto = require('node:crypto');
const { Secret, TOTP } = require('otpauth');
const QR = require('qrcode-terminal/vendor/QRCode');
const { pool, transaction } = require('../config/db');
const mail = require('./correo');
const { FRONTEND_URL, SESSION_SECRET, TOTP: anteriores } = require('../config/env');
const { randomToken, digest, verificarClaveContraBase, hashearClaveParaBase, segundoFactor } = require('./tokens');
const { registrarAuditoria } = require('./auditoria');

// La clave de cifrado se deriva una sola vez. El contexto y el identificador
// vinculan cada secreto a su cuenta o a la operación de alta pendiente.
const key = crypto.hkdfSync('sha256', SESSION_SECRET, '', 'gestor-documental/totp/v1', 32);
function sellar(valor, contexto) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(contexto));
  const bytes = Buffer.concat([cipher.update(valor, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), bytes]);
}
function abrir(datos, contexto) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, datos.subarray(0, 12));
  decipher.setAAD(Buffer.from(contexto));
  decipher.setAuthTag(datos.subarray(12, 28));
  return Buffer.concat([decipher.update(datos.subarray(28)), decipher.final()]).toString('utf8');
}

async function prepararTablas() {
  // Actualización aditiva. El servicio no necesita permisos DDL después del primer arranque.
  for (const [tabla, campos] of [
    ['gd_autenticadores', 'uid BIGINT UNSIGNED PRIMARY KEY, secreto VARBINARY(128) NOT NULL'],
    ['gd_invitaciones_admin', `referencia CHAR(64) CHARACTER SET ascii PRIMARY KEY,
      emisor BIGINT UNSIGNED NOT NULL, datos VARBINARY(1024) NOT NULL,
      etapa ENUM('correo','qr') NOT NULL, intentos TINYINT UNSIGNED NOT NULL DEFAULT 0,
      vence DATETIME NOT NULL, INDEX(vence), INDEX(emisor)`],
    ['gd_altas_admin', `sid CHAR(64) CHARACTER SET ascii PRIMARY KEY,
      referencia CHAR(64) CHARACTER SET ascii NOT NULL, datos VARBINARY(1024) NOT NULL,
      intentos TINYINT UNSIGNED NOT NULL DEFAULT 0, vence DATETIME NOT NULL, INDEX(vence),
      FOREIGN KEY (sid) REFERENCES gd_sesiones(sid) ON DELETE CASCADE`],
  ]) {
    try {
      await pool.query('SELECT 1 FROM ' + tabla + ' LIMIT 0');
    } catch (e) {
      if (e.code !== 'ER_NO_SUCH_TABLE') throw e;
      await pool.query('CREATE TABLE IF NOT EXISTS ' + tabla + ' (' + campos + ') ENGINE=InnoDB');
    }
  }
}

async function buscarSecreto(user, db = pool) {
  if (user.rol !== 'administrador') return null;
  const [[row]] = await db.execute('SELECT secreto FROM gd_autenticadores WHERE uid=?', [user.id]);
  if (row) return abrir(row.secreto, 'cuenta:' + user.id + ':' + user.usuario_cedula);
  return Object.hasOwn(anteriores, user.usuario_cedula) ? anteriores[user.usuario_cedula] : null;
}

// Tanto la activación como el alta bloquean los mismos registros antes de escribir.
async function hayCupo(db, excluir = 0, bloquear = true) {
  const [rows] = await db.query(
    "SELECT id FROM usuarios WHERE rol='administrador' AND activo=1 ORDER BY id" + (bloquear ? ' FOR UPDATE' : ''),
  );
  return rows.filter((r) => Number(r.id) !== excluir).length < 3;
}
const lleno = 'Ya hay tres administradores activos. Desactiva una cuenta que ya no se utilice antes de continuar.';
function imagen(usuario, secreto) {
  const otp = new TOTP({ issuer: 'Gestor Documental', label: usuario, secret: secreto });
  const qr = new QR(-1, 0);
  qr.addData(otp.toString());
  qr.make();
  return qr.modules.map((fila) => fila.map((bit) => bit ? '1' : '0').join(''));
}
const error = (res, mensaje, status = 400) => res.status(status).json({ status: 'error', mensaje });

async function iniciarAlta(req, res, usuario, correo, clave) {
  const { uid, sid } = req.sesion;
  if (!(await hayCupo(pool, 0, false))) return error(res, lleno, 409);
  const [[existe]] = await pool.execute('SELECT id FROM usuarios WHERE usuario_cedula=? OR correo=? LIMIT 1', [usuario, correo]);
  if (existe || Object.hasOwn(anteriores, usuario))
    return error(res, 'Ese usuario o correo ya está registrado o reservado.', 409);
  const [[actor]] = await pool.execute("SELECT contrasena FROM usuarios WHERE id=? AND rol='administrador' AND activo=1", [uid]);
  if (!actor || !(await verificarClaveContraBase(req.body.claveAdmin, actor.contrasena))) {
    await registrarAuditoria(req, 'ALTA_ADMIN_DENEGADA');
    return error(res, 'Comprueba tu contraseña de administrador.', 403);
  }
  if (req.body.claveAdmin === clave) return error(res, 'Usa una contraseña inicial distinta de la tuya.');
  const secreto = new Secret({ size: 20 }).base32;
  const hash = await hashearClaveParaBase(clave);
  const ticket = randomToken();
  const ref = digest(ticket);
  if (req.body.enviarCorreo === true) {
    // La invitación no depende de que el administrador permanezca conectado.
    const sobre = sellar(JSON.stringify({ usuario, correo, hash }), 'correo:' + uid + ':' + ref);
    await pool.execute(
      "INSERT INTO gd_invitaciones_admin(referencia,emisor,datos,etapa,vence) VALUES (?,?,?,'correo',UTC_TIMESTAMP()+INTERVAL 30 MINUTE)",
      [ref,uid,sobre],
    );
    const enviado = await mail.enviarCorreo(correo, 'Vincula tu autenticador al Gestor Documental',
      'Tu usuario es ' + usuario + '. Abre este enlace de un solo uso en un equipo de confianza antes de 30 minutos. ' +
      'Necesitarás la contraseña inicial que te entregará el administrador por separado. No reenvíes este mensaje.\n' +
      FRONTEND_URL + '/login.html#altaAdmin=' + ticket);
    if (!enviado.ok) {
      await pool.execute('DELETE FROM gd_invitaciones_admin WHERE referencia=?', [ref]);
      return error(res, 'No se pudo enviar la invitación. Revisa Mailjet y su remitente.', 503);
    }
    await registrarAuditoria(req, 'INVITACION_ADMIN', usuario);
    return res.status(202).json({ status: 'invitado' });
  }
  const datos = sellar(JSON.stringify({ usuario, correo, hash, secreto }), 'alta:' + sid + ':' + ref);
  const qr = imagen(usuario, secreto);
  await pool.execute(
    `INSERT INTO gd_altas_admin (sid,referencia,datos,vence) VALUES (?,?,?,UTC_TIMESTAMP()+INTERVAL 5 MINUTE)
     ON DUPLICATE KEY UPDATE referencia=?,datos=?,intentos=0,vence=UTC_TIMESTAMP()+INTERVAL 5 MINUTE`,
    [sid, ref, datos, ref, datos],
  );
  await registrarAuditoria(req, 'ALTA_ADMIN_INICIADA', usuario);
  res.status(202).json({ status: 'pendiente', usuario, ticket, qr });
}

async function cancelar(req, res) {
  await pool.execute('DELETE FROM gd_altas_admin WHERE sid=? AND referencia=?',
    [req.sesion.sid, digest(String(req.body?.ticket || ''))]);
  res.sendStatus(204);
}

const vigente = `SELECT a.datos,a.emisor,a.intentos FROM gd_invitaciones_admin a
  JOIN usuarios u ON u.id=a.emisor WHERE a.referencia=? AND a.etapa=? AND a.vence>UTC_TIMESTAMP()
  AND u.rol='administrador' AND u.activo=1 AND u.debe_cambiar_clave=0 FOR UPDATE`;

async function abrirInvitacion(req, res) {
  const ref = digest(String(req.body?.ticket || ''));
  const resultado = await transaction(async (db) => {
    const [[row]] = await db.execute(vigente, [ref, 'correo']);
    if (!row) return null;
    const datos = JSON.parse(abrir(row.datos, 'correo:' + row.emisor + ':' + ref));
    if (!(await verificarClaveContraBase(req.body?.clave, datos.hash))) {
      if (row.intentos >= 4)
        await db.execute('DELETE FROM gd_invitaciones_admin WHERE referencia=?', [ref]);
      else await db.execute('UPDATE gd_invitaciones_admin SET intentos=intentos+1 WHERE referencia=?', [ref]);
      return null;
    }
    const ticket = randomToken();
    const next = digest(ticket);
    datos.secreto = new Secret({ size: 20 }).base32;
    const sobre = sellar(JSON.stringify(datos), 'qr:' + row.emisor + ':' + next);
    const [r] = await db.execute(
      "UPDATE gd_invitaciones_admin SET referencia=?,datos=?,etapa='qr',intentos=0,vence=UTC_TIMESTAMP()+INTERVAL 5 MINUTE WHERE referencia=? AND vence>UTC_TIMESTAMP()",
      [next, sobre, ref]);
    if (!r.affectedRows) return null;
    return { usuario: datos.usuario, ticket, qr: imagen(datos.usuario, datos.secreto) };
  });
  if (!resultado) return error(res, 'Comprueba la contraseña inicial. El enlace también puede haber vencido o haberse usado.', 400);
  res.json(resultado);
}

function vincular(req, res) {
  return completarAlta(req, res, true);
}
function confirmar(req, res) {
  return completarAlta(req, res, false);
}
async function completarAlta(req, res, remoto) {
  const { sid, uid } = req.sesion || {};
  const ref = digest(String(req.body?.ticket || ''));
  const resultado = await transaction(async (db) => {
    const cupo = await hayCupo(db);
    const [[alta]] = remoto ? await db.execute(vigente, [ref, 'qr']) : await db.execute(
      `SELECT a.datos,a.intentos FROM gd_altas_admin a JOIN gd_sesiones s ON s.sid=a.sid
       JOIN usuarios u ON u.id=s.uid WHERE a.sid=? AND a.referencia=? AND a.vence>UTC_TIMESTAMP()
       AND s.uid=? AND s.vence>UTC_TIMESTAMP() AND u.rol='administrador' AND u.activo=1 FOR UPDATE`,
      [sid, ref, uid],
    );
    if (!alta) return { error: 'El QR venció o fue cancelado. Inicia el alta otra vez.' };
    const quitar = () => remoto
      ? db.execute('DELETE FROM gd_invitaciones_admin WHERE referencia=?', [ref])
      : db.execute('DELETE FROM gd_altas_admin WHERE sid=?', [sid]);
    if (!cupo) {
      await quitar();
      return { error: lleno };
    }
    const { usuario, correo, hash, secreto } = JSON.parse(abrir(alta.datos, remoto ? 'qr:' + alta.emisor + ':' + ref : 'alta:' + sid + ':' + ref));
    const paso = segundoFactor({ usuario_cedula: usuario, rol: 'administrador' }, req.body?.codigo, secreto);
    if (!Number.isSafeInteger(paso)) {
      const restantes = 4 - alta.intentos;
      if (restantes <= 0) {
        await quitar();
        return { error: 'Agotaste los intentos. Inicia el alta con otro QR.' };
      }
      if (remoto) await db.execute('UPDATE gd_invitaciones_admin SET intentos=intentos+1 WHERE referencia=?', [ref]);
      else await db.execute('UPDATE gd_altas_admin SET intentos=intentos+1 WHERE sid=?', [sid]);
      return { error: 'Código incorrecto. Intenta con un código nuevo. Intentos restantes: ' + restantes, restantes };
    }
    const [r] = await db.execute(
      `INSERT INTO usuarios(usuario_cedula,correo,contrasena,rol,activo,debe_cambiar_clave,contador_si)
       VALUES (?,?,?,'administrador',1,1,0)`, [usuario, correo, hash],
    );
    const id = r.insertId;
    await db.execute('INSERT INTO gd_autenticadores(uid,secreto) VALUES (?,?)',
      [id, sellar(secreto, 'cuenta:' + id + ':' + usuario)]);
    await db.execute('INSERT INTO gd_mfa(uid,paso) VALUES (?,?)', [id, paso]);
    await quitar();
    return { id, usuario };
  });
  if (resultado.error) {
    await registrarAuditoria(req, 'ALTA_ADMIN_NO_CONFIRMADA');
    return error(res, resultado.error, resultado.restantes ? 422 : 409);
  }
  await registrarAuditoria(req, 'USUARIO_CREAR', String(resultado.id), 'administrador con autenticador');
  res.status(201).json({ status: 'success', id: resultado.id, usuario_cedula: resultado.usuario });
}

module.exports = { abrirInvitacion, vincular, prepararTablas, iniciarAlta, confirmar, cancelar, buscarSecreto, hayCupo, lleno };
