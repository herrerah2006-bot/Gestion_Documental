const express = require('express');
const { pool, transaction } = require('../config/db');
const { FRONTEND_URL, ROLES_VALIDOS } = require('../config/env');
const { randomToken, digest, hashearClaveParaBase, passwordOK } = require('../services/tokens');
const { registrarAuditoria } = require('../services/auditoria');
const { exigirSesionEnBase, exigirRol, limitar } = require('../middleware/seguridad');
const altas = require('../services/alta-admin');
const mail = require('../services/correo');
const validId = (s) => typeof s === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(s);
const validEmail = (s) => s.length <= 254 && /^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(s);
const error = (res, mensaje = 'Datos no válidos.', status = 400) =>
  res.status(status).json({ status: 'error', mensaje });
const admin = [exigirSesionEnBase, exigirRol(['administrador'])];
const pending = { status: 'pending', mensaje: 'Si procede, la solicitud quedará pendiente en el panel de administración.' };
module.exports = function () {
  const router = express.Router();
  router.get('/usuarios/contador-si', exigirSesionEnBase, async (req, res) => {
    const user = req.sesion.usuario;
    const [[r]] = await pool.execute('SELECT COALESCE(contador_si,0) AS n FROM usuarios WHERE usuario_cedula=?', [
      user,
    ]);
    if (!r) return error(res, 'Usuario no encontrado.', 404);
    res.json({ status: 'success', usuario_cedula: user, contador_si: r.n, contadorSi: r.n });
  });
  router.get('/usuarios', exigirSesionEnBase, async (req, res) => {
    const all = req.sesion.rol === 'administrador';
    const [rows] = await pool.execute(
      'SELECT id,usuario_cedula,rol,activo,debe_cambiar_clave,contador_si,fecha_creacion FROM usuarios ' +
        (all ? 'ORDER BY id LIMIT 200' : 'WHERE id=?'),
      all ? [] : [req.sesion.uid],
    );
    res.json(rows);
  });
  async function guardar(req, res) {
    const edit = req.method === 'PUT';
    const id = Number(req.params.id);
    const b = req.body || {};
    const user = String(b.usuario_cedula || b.usuario || '').trim();
    const pw = b.contrasena ?? b.clave ?? '';
    const rol = b.rol || 'usuario';
    const activo = Number(b.activo ?? 1);
    if (
      !validId(user) ||
      !ROLES_VALIDOS.has(rol) ||
      ![0, 1].includes(activo) ||
      (edit && !Number.isSafeInteger(id))
    )
      return error(res);
    if ((!edit || pw !== '') && !passwordOK(pw))
      return error(
        res,
        'Usa una clave de al menos 15 caracteres, con al menos cinco diferentes, y como máximo 72 bytes.',
      );
    if (!edit && rol === 'administrador') {
      const email = String(b.correo || user + '@gestor.local').toLowerCase();
      if (!validEmail(email) || !activo || (b.enviarCorreo && (!b.correo || email.endsWith('.local'))))
        return error(res, 'Indica un correo válido para el administrador nuevo.');
      return altas.iniciarAlta(req, res, user, email, pw);
    }
    const hash = pw ? await hashearClaveParaBase(pw) : null;
    let uid = id;
    if (edit) {
      if (id === req.sesion.uid && (rol !== 'administrador' || !activo || pw))
        return error(res, 'Para tu cuenta utiliza Cambiar contraseña.');
      const updated = await transaction(async (db) => {
        if (rol === 'administrador' && activo && !(await altas.hayCupo(db, id))) return 'lleno';
        const [[old]] = await db.execute('SELECT usuario_cedula,rol,activo FROM usuarios WHERE id=? FOR UPDATE', [
          id,
        ]);
        if (!old || old.usuario_cedula !== user) return false;
        if (rol === 'administrador' && old.rol !== rol) return 'promocion';
        if (rol === 'administrador' && activo && !(await altas.buscarSecreto({ id, ...old }, db)))
          return 'sinFactor';
        await db.execute(
          'UPDATE usuarios SET rol=?,activo=?' +
            (hash ? ',contrasena=?,debe_cambiar_clave=1' : '') +
            ' WHERE id=?',
          hash ? [rol, activo, hash, id] : [rol, activo, id],
        );
        if (hash || rol !== old.rol || activo !== old.activo) {
          await db.execute('DELETE FROM gd_sesiones WHERE uid=?', [id]);
          await db.execute('DELETE FROM gd_invitaciones_admin WHERE emisor=?', [id]);
        }
        return true;
      });
      if (updated === 'lleno') return error(res, altas.lleno, 409);
      if (updated === 'promocion') return error(res, 'Crea una cuenta de administrador con su propio QR.');
      if (updated === 'sinFactor') return error(res, 'Esta cuenta anterior requiere un autenticador configurado.');
      if (!updated) return error(res, 'El identificador del propietario es permanente.');
    } else {
      const email = String(b.correo || user + '@gestor.local').toLowerCase();
      if (!validEmail(email)) return error(res);
      const [r] = await pool.execute(
        'INSERT INTO usuarios(usuario_cedula,correo,contrasena,rol,activo,debe_cambiar_clave,contador_si) VALUES(?,?,?,?,?,1,0)',
        [user, email, hash, rol, activo],
      );
      uid = r.insertId;
    }
    await registrarAuditoria(req, edit ? 'USUARIO_ACTUALIZAR' : 'USUARIO_CREAR', String(uid), rol);
    res.status(edit ? 200 : 201).json({ status: 'success', id: uid, usuario_cedula: user, activo, rol });
  }
  const porAdmin = (req) => req.sesion.uid;
  const limitarAltas = limitar('alta-admin', 8, porAdmin);
  router.post('/usuarios', ...admin, (req, res, next) =>
    req.body?.rol === 'administrador' ? limitarAltas(req, res, next) : next(), guardar);
  router.post('/usuarios/alta/confirmar', ...admin, limitar('confirmar-admin', 20, porAdmin), altas.confirmar);
  router.post('/usuarios/alta/cancelar', ...admin, altas.cancelar);
  const porTicket = (req) => String(req.body?.ticket || '').slice(0, 64);
  router.post('/usuarios/alta/abrir', limitar('abrir-qr', 10, porTicket), altas.abrirInvitacion);
  router.post('/usuarios/alta/vincular', limitar('vincular-qr', 10, porTicket), altas.vincular);
  router.put('/usuarios/:id', ...admin, guardar);
  router.delete('/usuarios/:id', ...admin, async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id === req.sesion.uid)
      return error(res, 'No se puede desactivar esta cuenta.');
    await transaction(async (db) => {
      await db.execute('DELETE FROM gd_invitaciones_admin WHERE emisor=?', [id]);
      await db.execute('UPDATE usuarios SET activo=0 WHERE id=?', [id]);
      await db.execute('DELETE FROM gd_sesiones WHERE uid=?', [id]);
    });
    await registrarAuditoria(req, 'USUARIO_DESACTIVAR', String(id));
    res.json({ status: 'success', mensaje: 'Cuenta desactivada. Se conserva la titularidad de los documentos.' });
  });
  router.post('/usuarios/registro', limitar('solicitudes', 5), async (req, res) => {
    const correo = String(req.body?.correo || '')
      .trim()
      .toLowerCase();
    const rol = req.body?.rol || 'usuario';
    if (!validEmail(correo) || !['usuario', 'lector'].includes(rol)) return error(res);
    const token = randomToken(),
      key = digest(token);
    const user =
      correo
        .split('@')[0]
        .replace(/[^a-z0-9._-]/g, '')
        .slice(0, 30) || 'usuario';
    await pool.execute('DELETE FROM gd_invitaciones WHERE correo=? AND vence<=UTC_TIMESTAMP()', [correo]);
    try {
      const [r] = await pool.execute(
        "INSERT INTO gd_invitaciones(token,correo,usuario,rol,estado,vence) SELECT ?,?,?,?,'pendiente',UTC_TIMESTAMP()+INTERVAL 24 HOUR WHERE NOT EXISTS (SELECT 1 FROM usuarios WHERE correo=?)",
        [key, correo, user, rol, correo],
      );
      if (!r.affectedRows) return res.json(pending);
    } catch (e) {
      if (e.code === 'ER_DUP_ENTRY') return res.json(pending);
      throw e;
    }
    res.json(pending);
  });
  router.get('/usuarios/solicitudes', ...admin, async (req, res) => {
    const [rows] = await pool.query(
      "SELECT token AS solicitudId,correo,usuario,rol FROM gd_invitaciones WHERE estado='pendiente' AND vence>UTC_TIMESTAMP() ORDER BY vence LIMIT 100",
    );
    res.json({ solicitudes: rows });
  });
  router.post('/usuarios/rechazar', ...admin, async (req, res) => {
    const id = String(req.body?.solicitudId || '');
    if (!/^[a-f0-9]{64}$/.test(id)) return error(res);
    const [r] = await pool.execute("DELETE FROM gd_invitaciones WHERE token=? AND estado='pendiente'", [id]);
    if (!r.affectedRows) return error(res, 'La solicitud ya no está pendiente.', 409);
    await registrarAuditoria(req, 'SOLICITUD_RECHAZAR');
    res.json({ status: 'success' });
  });
  router.post('/usuarios/invitar', ...admin, limitar('invitacion', 20, porAdmin), async (req, res) => {
    const { usuario, rol } = req.body || {};
    const correo = String(req.body?.correo || '').trim().toLowerCase();
    if (!validId(usuario) || !validEmail(correo) || !['usuario','lector'].includes(rol))
      return error(res, 'Revisa el nombre, el correo y el rol.');
    const token = randomToken();
    const key = digest(token);
    await pool.execute('DELETE FROM gd_invitaciones WHERE correo=? AND vence<=UTC_TIMESTAMP()', [correo]);
    const [r] = await pool.execute(
      "INSERT INTO gd_invitaciones(token,correo,usuario,rol,estado,vence) SELECT ?,?,?,?,'aprobada',UTC_TIMESTAMP()+INTERVAL 30 MINUTE WHERE NOT EXISTS (SELECT 1 FROM usuarios WHERE correo=? OR usuario_cedula=?)",
      [key,correo,usuario,rol,correo,usuario],
    );
    if (!r.affectedRows) return error(res, 'Usuario o correo en uso.', 409);
    const enviado = await invitar(correo, usuario, token);
    if (!enviado.ok) {
      await pool.execute('DELETE FROM gd_invitaciones WHERE token=?', [key]);
      return error(res, 'No se pudo enviar la invitación. Revisa Mailjet y el remitente.', 503);
    }
    await registrarAuditoria(req, 'INVITACION_CREAR', usuario, rol);
    res.json({ status: 'invitado' });
  });
  function invitar(correo, usuario, token) {
    return mail.enviarCorreo(correo, 'Activa tu cuenta',
      'Tu usuario es ' + usuario + '. Elige tu contraseña antes de 30 minutos.\n' +
      FRONTEND_URL + '/login.html#activarToken=' + token);
  }
  router.post('/usuarios/solicitud', ...admin, async (req, res) => {
    const [[row]] = await pool.execute(
      "SELECT correo,rol,usuario AS usuarioAsignado FROM gd_invitaciones WHERE token=? AND estado='pendiente' AND vence>UTC_TIMESTAMP()",
      [digest(String(req.body?.token))],
    );
    if (!row) return error(res, 'Solicitud no disponible.', 404);
    res.json({ status: 'success', ...row });
  });
  router.post('/usuarios/aprobar', ...admin, async (req, res) => {
    const key = req.body?.solicitudId || digest(String(req.body?.token));
    if (typeof key !== 'string' || !/^[a-f0-9]{64}$/.test(key)) return error(res);
    const user = req.body?.usuario;
    if (!validId(user)) return error(res);
    const [[row]] = await pool.execute(
      "SELECT correo,rol FROM gd_invitaciones WHERE token=? AND estado='pendiente' AND vence>UTC_TIMESTAMP()",
      [key],
    );
    if (!row) return error(res, 'Solicitud no disponible.', 404);
    const [[existing]] = await pool.execute('SELECT id FROM usuarios WHERE correo=? OR usuario_cedula=?', [
      row.correo,
      user,
    ]);
    if (existing) return error(res, 'Correo o usuario ya asignado.', 409);
    const token = randomToken(),
      next = digest(token);
    const [r] = await pool.execute(
      "UPDATE gd_invitaciones SET token=?,usuario=?,estado='aprobada',vence=UTC_TIMESTAMP()+INTERVAL 30 MINUTE WHERE token=? AND estado='pendiente' AND vence>UTC_TIMESTAMP()",
      [next, user, key],
    );
    if (!r.affectedRows) return error(res, 'Solicitud no disponible.', 409);
    const sent = await invitar(row.correo, user, token);
    if (!sent.ok) {
      await pool.execute("UPDATE gd_invitaciones SET token=?,estado='pendiente' WHERE token=?", [key, next]);
      return error(res, 'No se pudo enviar la invitación. Reintenta la aprobación.', 503);
    }
    await registrarAuditoria(req, 'SOLICITUD_APROBAR', user, row.rol);
    res.json({ status: 'success', mensaje: 'Invitación enviada. Caduca en 30 minutos.' });
  });
  router.post('/usuarios/activar', limitar('activar', 10), async (req, res) => {
    const key = digest(String(req.body?.token));
    const pw = req.body?.nuevaClave;
    if (!passwordOK(pw))
      return error(
        res,
        'Elige una frase de 15 caracteres o más, hasta 72 bytes, con al menos cinco caracteres diferentes.',
      );
    const hash = await hashearClaveParaBase(pw);
    const user = await transaction(async (db) => {
      const [[row]] = await db.execute(
        "SELECT usuario,correo,rol FROM gd_invitaciones WHERE token=? AND estado='aprobada' AND vence>UTC_TIMESTAMP() FOR UPDATE",
        [key],
      );
      if (!row || !['usuario', 'lector'].includes(row.rol)) return null;
      await db.execute(
        'INSERT INTO usuarios(usuario_cedula,correo,contrasena,rol,activo,debe_cambiar_clave,contador_si) VALUES(?,?,?,?,1,0,0)',
        [row.usuario, row.correo, hash, row.rol],
      );
      await db.execute('DELETE FROM gd_invitaciones WHERE token=?', [key]);
      return row.usuario;
    });
    if (!user) return error(res, 'Enlace vencido o ya utilizado.', 410);
    await registrarAuditoria(req, 'CUENTA_ACTIVADA', user);
    res.json({
      status: 'success',
      usuario: user,
      mensaje: 'Cuenta activada. Inicia sesión con tu nueva contraseña.',
    });
  });
  return router;
};
