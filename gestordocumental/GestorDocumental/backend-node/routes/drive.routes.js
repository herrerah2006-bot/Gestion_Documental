const express = require('express');
const { CARPETA_DRIVE_POR_DEFECTO: root } = require('../config/env');
const { crearClienteDrive, ejecutarConLimiteDrive, listarTodosLosArchivosDrive } = require('../services/drive');
const { exigirSesionEnBase, exigirRol, limitar } = require('../middleware/seguridad');
const { registrarAuditoria } = require('../services/auditoria');
const { exigir, leerPDF, max } = require('../services/archivos');
const folder = 'application/vnd.google-apps.folder';
const pdf = 'application/pdf';
const shortcut = 'application/vnd.google-apps.shortcut';
const valid = (id) => typeof id === 'string' && /^[\w-]{1,160}$/.test(id);
async function metadata(drive, id) {
  exigir(valid(id));
  const { data } = await drive.files.get(
    { fileId: id, fields: 'id,mimeType,parents,trashed,size,shortcutDetails,capabilities(canDownload),resourceKey', supportsAllDrives: true },
    { timeout: 12000 },
  );
  exigir(data?.id === id && data.trashed === false && data.parents?.length === 1, 403);
  return data;
}
async function carpeta(drive, id) {
  if (id === root) return;
  exigir(valid(id) && valid(root));
  // Comprobar la pertenencia desde la raíz, incluso si Google omite parents
  // al consultar los metadatos individuales de una carpeta compartida.
  let pageToken;
  let pages = 0;
  do {
    const { data } = await drive.files.list({
      q: `'${root}' in parents and trashed = false and mimeType = '${folder}'`,
      fields: 'nextPageToken,files(id,mimeType)',
      pageSize: 1000,
      pageToken,
      supportsAllDrives: true,
      includeItemsFromAllDrives: true,
    }, { timeout: 12000 });
    const dirs = data.files || [];
    if (dirs.some((f) => f.id === id && f.mimeType === folder)) return;
    exigir(++pages <= 10, 413);
    pageToken = data.nextPageToken;
  } while (pageToken);
  exigir(false, 403);
}
// Drive puede omitir parents en files.get. Verificar el ID desde el
// listado actual de la carpeta autorizada, sin aceptar rutas del cliente.
async function pdfEnCarpeta(drive, id, origen) {
  exigir(valid(id) && valid(origen));
  await carpeta(drive, origen);
  let pageToken;
  for (let pagina = 0; pagina < 10; pagina++) {
    const { data } = await drive.files.list({
      q: `'${origen}' in parents and trashed = false and (mimeType = '${pdf}' or mimeType = '${shortcut}')`,
      fields: 'nextPageToken,files(id,mimeType,size,resourceKey,capabilities(canDownload),shortcutDetails)',
      pageSize: 1000,
      pageToken,
      supportsAllDrives: true,
      includeItemsFromAllDrives: true,
    }, { timeout: 12000 });
    const f = data.files?.find((item) => item.id === id);
    if (f) {
      if (f.mimeType === shortcut) {
        // El destino también debe estar en el ámbito autorizado.
        const target = await metadata(drive, f.shortcutDetails?.targetId);
        await carpeta(drive, target.parents[0]);
        return validarDescarga(target);
      }
      return validarDescarga(f);
    }
    if (!data.nextPageToken) break;
    pageToken = data.nextPageToken;
  }
  exigir(false, 403);
}

function validarDescarga(f) {
  exigir(f.mimeType === pdf, 415);
  if (f.capabilities?.canDownload === false)
    throw Object.assign(new Error(), { status: 403, motivo: 'DESCARGA_RESTRINGIDA' });
  exigir(Number(f.size) > 0 && Number(f.size) <= max, 413);
  return f;
}

async function autorizar(drive, id) {
  let f = await metadata(drive, id);
  await carpeta(drive, f.parents[0]);
  if (f.mimeType === shortcut) {
    f = await metadata(drive, f.shortcutDetails?.targetId);
    await carpeta(drive, f.parents[0]);
  }
  return validarDescarga(f).id;
}
module.exports = function () {
  const r = express.Router();
  r.use(
    exigirSesionEnBase,
    exigirRol(['administrador', 'usuario']),
    limitar('drive', 240, (q) => q.sesion.uid),
  );
  r.use((req, res, next) => {
    exigir(valid(root), 503);
    next();
  });
  r.get(['/listar', '/pdfs', '/listar/:folder', '/pdfs/:folder'], async (req, res) => {
    const drive = crearClienteDrive();
    const id = req.params.folder || req.query.folder || root;
    await ejecutarConLimiteDrive(() => carpeta(drive, id));
    const list = await listarTodosLosArchivosDrive(
      drive,
      "'" + id + "' in parents and trashed=false",
      'files(id,name,mimeType,shortcutDetails)',
    );
    const files = [];
    for (const item of list) {
      if (item.mimeType === pdf || (id === root && req.path.startsWith('/listar') && item.mimeType === folder))
        files.push({ id: item.id, name: item.name, mimeType: item.mimeType });
      if (item.mimeType === shortcut && item.shortcutDetails?.targetMimeType === pdf) {
        try {
          await ejecutarConLimiteDrive(() => autorizar(drive, item.id));
          files.push({ id: item.id, name: item.name, mimeType: pdf });
        } catch {
          await registrarAuditoria(req, 'DRIVE_ENLACE_OMITIDO', item.id);
        }
      }
    }
    await registrarAuditoria(req, 'DRIVE_LISTAR', id);
    res.json({ status: 'success', files });
  });
  r.get(['/archivo/:id', '/archivo/:carpeta/:id'], async (req, res) => {
    const drive = crearClienteDrive();
    try {
      const result = await ejecutarConLimiteDrive(async () => {
        const dir = req.params.carpeta;
        const archivo = dir
          ? await pdfEnCarpeta(drive, req.params.id, dir === 'raiz' ? root : dir)
          : { id: await autorizar(drive, req.params.id) };
        const { id, resourceKey } = archivo;
        const headers = resourceKey ? { 'X-Goog-Drive-Resource-Keys': id + '/' + resourceKey } : {};
        const { data } = await drive.files.get(
          { fileId: id, alt: 'media', supportsAllDrives: true },
          { responseType: 'stream', timeout: 20000, headers },
        );
        return { id, buf: await leerPDF(data) };
      });
      await registrarAuditoria(req, 'DRIVE_DESCARGA', result.id);
      res
        .set({
          'Content-Disposition': 'inline; filename="documento.pdf"',
          'X-Frame-Options': 'SAMEORIGIN',
          'Content-Security-Policy': "frame-ancestors 'self'",
        })
        .type('application/pdf')
        .send(result.buf);
    } catch (e) {
      await registrarAuditoria(req, 'DRIVE_RECHAZO');
      throw e;
    }
  });
  r.use((err, req, res, next) => {
    const status = Number(err.response?.status || err.status || err.code);
    const phase = req.path.startsWith('/archivo/') ? 'descarga' : 'listado';
    const motivo = err.motivo || (err.response ? 'PROVEEDOR' : 'VALIDACION');
    console.warn(JSON.stringify({ evento: 'DRIVE_ERROR', fase: phase, estado: status || 500, motivo }));
    if (!res.headersSent && motivo === 'DESCARGA_RESTRINGIDA')
      return res.status(403).json({ status: 'error', motivo });
    if (res.headersSent || !err.response) return next(err);
    const code = status === 429 ? 429 : [403, 404].includes(status) ? 403 : 503;
    res.status(code).json({ status: 'error', mensaje: 'No se pudo consultar Google Drive.' });
  });
  return r;
};
module.exports.autorizar = autorizar;
