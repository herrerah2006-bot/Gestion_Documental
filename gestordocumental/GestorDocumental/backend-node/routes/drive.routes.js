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

async function metadata(drive, id, { requireSingleParent = false } = {}) {
  exigir(valid(id));
  const { data } = await drive.files.get(
    {
      fileId: id,
      fields: 'id,mimeType,parents,trashed,size,shortcutDetails,capabilities(canDownload),resourceKey',
      supportsAllDrives: true,
    },
    { timeout: 12000 },
  );
  exigir(data?.id === id && data.trashed === false, 403);
  if (requireSingleParent) {
    exigir(Array.isArray(data.parents) && data.parents.length === 1, 403);
  }
  return data;
}

// Verifica si `id` está dentro de `root` (soporta carpetas y subcarpetas anidadas).
async function carpeta(drive, id) {
  if (id === root) return;
  exigir(valid(id) && valid(root));

  const visitados = new Set();
  const cola = [root];
  let consultas = 0;

  while (cola.length) {
    const actual = cola.shift();
    if (visitados.has(actual)) continue;
    visitados.add(actual);

    let pageToken;
    do {
      exigir(++consultas <= 40, 413);
      const { data } = await drive.files.list(
        {
          q: `'${actual}' in parents and trashed = false and mimeType = '${folder}'`,
          fields: 'nextPageToken,files(id,mimeType)',
          pageSize: 1000,
          pageToken,
          supportsAllDrives: true,
          includeItemsFromAllDrives: true,
        },
        { timeout: 12000 },
      );
      for (const dir of data.files || []) {
        if (dir.id === id) return;
        if (!visitados.has(dir.id)) cola.push(dir.id);
      }
      pageToken = data.nextPageToken;
    } while (pageToken);
  }

  exigir(false, 403);
}

function validarDescarga(f) {
  exigir(f.mimeType === pdf, 415);
  if (f.capabilities?.canDownload === false) {
    throw Object.assign(new Error(), { status: 403, motivo: 'DESCARGA_RESTRINGIDA' });
  }
  exigir(Number(f.size) > 0 && Number(f.size) <= max, 413);
  return f;
}

async function pdfEnCarpeta(drive, id, origen) {
  exigir(valid(id) && valid(origen));
  await carpeta(drive, origen);

  let pageToken;
  for (let pagina = 0; pagina < 10; pagina++) {
    const { data } = await drive.files.list(
      {
        q: `'${origen}' in parents and trashed = false and (mimeType = '${pdf}' or mimeType = '${shortcut}')`,
        fields: 'nextPageToken,files(id,mimeType,size,resourceKey,capabilities(canDownload),shortcutDetails)',
        pageSize: 1000,
        pageToken,
        supportsAllDrives: true,
        includeItemsFromAllDrives: true,
      },
      { timeout: 12000 },
    );
    const f = data.files?.find((item) => item.id === id);
    if (f) {
      if (f.mimeType === shortcut) {
        const targetId = f.shortcutDetails?.targetId;
        const target = await metadata(drive, targetId);
        const parentId = target.parents?.[0] || f.shortcutDetails?.targetParentId;
        if (parentId) await carpeta(drive, parentId);
        return validarDescarga(target);
      }
      return validarDescarga(f);
    }
    if (!data.nextPageToken) break;
    pageToken = data.nextPageToken;
  }
  exigir(false, 403);
}

async function autorizar(drive, id) {
  let f = await metadata(drive, id);
  if (f.parents?.[0]) await carpeta(drive, f.parents[0]);
  if (f.mimeType === shortcut) {
    const targetId = f.shortcutDetails?.targetId;
    f = await metadata(drive, targetId);
    if (f.parents?.[0]) await carpeta(drive, f.parents[0]);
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
      if (item.mimeType === pdf || (id === root && req.path.startsWith('/listar') && item.mimeType === folder)) {
        files.push({ id: item.id, name: item.name, mimeType: item.mimeType });
      }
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
    const googleReason = err.errors?.[0]?.reason || err.response?.data?.error?.errors?.[0]?.reason;
    console.warn(
      JSON.stringify({
        evento: 'DRIVE_ERROR',
        fase: phase,
        estado: status || 500,
        motivo,
        googleReason,
      }),
    );

    if (res.headersSent) return next(err);
    if (motivo === 'DESCARGA_RESTRINGIDA') {
      return res.status(403).json({ status: 'error', motivo });
    }
    if (!err.response && [400, 401, 403, 404, 413, 415, 429, 503].includes(status)) {
      return res.status(status).json({ status: 'error', motivo });
    }
    if (!err.response) return next(err);

    const code = status === 429 ? 429 : status === 404 ? 404 : status === 403 ? 403 : 503;
    res.status(code).json({
      status: 'error',
      motivo: code === 404 ? 'NO_ENCONTRADO' : 'PROVEEDOR',
      mensaje: 'No se pudo consultar Google Drive.',
    });
  });

  return r;
};

module.exports.autorizar = autorizar;
