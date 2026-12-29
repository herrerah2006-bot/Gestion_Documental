let carpetaActualAlias = 'raiz';
let historialCarpetas = [];
let seleccionadosModal = new Map();
const mapaAliasCarpetas = new Map([['raiz', 'raiz']]);
let contadorAlias = 0;
let consultaDrive = 0;

function avisoDrive(estado) {
  const avisos = {
    400: 'Carpeta no válida. Vuelve a la carpeta compartida.',
    401: 'La sesión ha vencido. Vuelve a iniciar sesión.',
    403: 'No hay acceso a este elemento. Verifica que siga en la carpeta compartida y tenga permiso de lectura.',
    404: 'El elemento ya no está disponible. Vuelve a la carpeta compartida.',
    413: 'La selección supera el límite permitido. Divide el contenido en lotes más pequeños.',
    415: 'El archivo no es un PDF válido.',
    429: 'Demasiadas consultas a Drive. Espera unos minutos y vuelve a intentarlo.',
    503: 'Drive no está disponible. Si persiste, revisa la conexión de la cuenta de servicio.',
  };
  return avisos[estado] || 'No se pudo consultar Drive. Comprueba la conexión e inténtalo de nuevo.';
}

function mostrarErrorDrive(contenedor, mensaje, reintentar) {
  const error = document.createElement('div');
  error.className = 'p-4 text-center text-red-600';
  error.setAttribute('role', 'alert');
  error.textContent = mensaje;
  const boton = document.createElement('button');
  boton.type = 'button';
  boton.className = 'px-3 py-1.5 text-blue-600 hover:underline';
  boton.textContent = 'Reintentar';
  boton.onclick = reintentar;
  error.append(' ', boton);
  contenedor.replaceChildren(error);
}

function registrarAliasCarpeta(idReal) {
  if (!idReal || idReal === 'raiz') return 'raiz';
  for (const [alias, real] of mapaAliasCarpetas.entries()) {
    if (real === idReal) return alias;
  }
  contadorAlias += 1;
  const nuevoAlias = `dir_${contadorAlias}`;
  mapaAliasCarpetas.set(nuevoAlias, idReal);
  return nuevoAlias;
}

function resolverIdDesdeAlias(alias) {
  if (!alias || alias === 'raiz') return '';
  return mapaAliasCarpetas.get(alias) || '';
}

function obtenerBaseBackendDrive() {
  if (window.__BACKEND_URL__) {
    return String(window.__BACKEND_URL__).replace(/\/+$/, '');
  }
  if (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') {
    return window.location.origin;
  }
  return '';
}

function obtenerHeadersDrive() {
  const headers = { Accept: 'application/json' };
  const seg = window.SeguridadCentral || window.seguridadCentral || null;
  const sesion =
    (seg && typeof seg.obtenerSesion === 'function' ? seg.obtenerSesion() : null) ||
    seg?.sesionActual ||
    seg?.sesion ||
    window.__SESION_ACTIVA__ ||
    null;
  const token =
    (seg && typeof seg.obtenerToken === 'function' ? seg.obtenerToken() : '') ||
    sesion?.token ||
    sesion?.accessToken ||
    seg?.token ||
    '';
  if (token) {
    headers.Authorization = `Bearer ${String(token).trim()}`;
  }
  return headers;
}

function fetchDrive(url, opciones = {}) {
  return fetch(url, {
    credentials: 'include',
    cache: 'no-store',
    ...opciones,
    headers: {
      ...obtenerHeadersDrive(),
      ...(opciones.headers || {}),
    },
  });
}

function iniciarImportacionDrive() {
  abrirSelectorDrive();
}

function abrirSelectorDrive() {
  carpetaActualAlias = 'raiz';
  historialCarpetas = [];
  seleccionadosModal.clear();

  let modal = document.getElementById('modalDrivePersonalizado');
  if (!modal) {
    modal = document.createElement('div');
    modal.id = 'modalDrivePersonalizado';
    modal.className = 'fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4';
    modal.innerHTML = window.gdHTML(
      `
            <div class="bg-white rounded-lg shadow-xl w-full max-w-lg border border-gray-200 overflow-hidden text-xs">
                <div class="flex items-center justify-between px-4 py-2.5 border-b bg-slate-50">
                    <div>
                        <div class="font-bold text-slate-800 text-sm">Google Drive (PDFs y Carpetas)</div>
                        <div id="rutaCarpetaDrive" class="text-[11px] text-gray-500">Carpeta compartida</div>
                    </div>
                    <button id="cerrarModalDrive" type="button" class="text-gray-400 hover:text-gray-700 text-sm cursor-pointer">✕</button>
                </div>
                <div class="px-4 py-2 border-b flex items-center justify-between bg-white">
                    <button id="btnVolverCarpetaDrive" type="button" class="text-blue-600 hover:underline disabled:opacity-40 cursor-pointer" disabled>
                        &lt; Volver atrás
                    </button>
                    <span id="contadorSeleccionDrive" class="text-gray-600">0 seleccionados</span>
                </div>
                <div id="listaItemsDrive" class="max-h-72 overflow-y-auto divide-y divide-gray-100"></div>
                <div id="avisoDescargaDrive" role="status" aria-live="polite" class="px-4 text-xs"></div>
                <div class="px-4 py-2.5 border-t bg-slate-50 flex flex-wrap justify-end gap-2">
                    <button id="btnProbarDrive" type="button" class="px-3 py-1.5 rounded border bg-white cursor-pointer" disabled>Comprobar descarga</button>
                    <button id="btnCancelarDrive" type="button" class="px-3 py-1.5 rounded border border-gray-300 bg-white text-gray-700 hover:bg-gray-100 cursor-pointer">
                        Cancelar
                    </button>
                    <button id="btnConfirmarDrive" type="button" class="px-3 py-1.5 rounded bg-blue-600 text-white font-semibold hover:bg-blue-500 cursor-pointer">
                        Importar seleccionados
                    </button>
                </div>
            </div>
        `,
      modal.tagName,
    );
    document.body.appendChild(modal);

    document.getElementById('cerrarModalDrive').onclick = cerrarModalDrive;
    document.getElementById('btnCancelarDrive').onclick = cerrarModalDrive;
    document.getElementById('btnVolverCarpetaDrive').onclick = volverCarpetaDrive;
    document.getElementById('btnConfirmarDrive').onclick = () => importarSeleccionModalDrive(false);
    document.getElementById('btnProbarDrive').onclick = () => importarSeleccionModalDrive(true);
  }

  modal.classList.remove('hidden');
  cargarContenidoCarpetaDrive('raiz', 'Carpeta compartida');
}

function cerrarModalDrive() {
  consultaDrive++;
  const modal = document.getElementById('modalDrivePersonalizado');
  if (modal) modal.classList.add('hidden');
}

async function cargarContenidoCarpetaDrive(aliasCarpeta, nombreCarpeta) {
  carpetaActualAlias = aliasCarpeta || 'raiz';
  document.getElementById('avisoDescargaDrive').textContent = '';
  document.getElementById('rutaCarpetaDrive').textContent = nombreCarpeta;
  document.getElementById('btnVolverCarpetaDrive').disabled = historialCarpetas.length === 0;

  const contenedor = document.getElementById('listaItemsDrive');
  contenedor.innerHTML = window.gdHTML(
    `<div class="p-4 text-center text-gray-500">Cargando elementos de Drive...</div>`,
    contenedor.tagName,
  );

  const revision = ++consultaDrive;
  const reintentar = () => cargarContenidoCarpetaDrive(aliasCarpeta, nombreCarpeta);
  actualizarContadorDrive();
  try {
    const base = obtenerBaseBackendDrive();
    const folder = resolverIdDesdeAlias(carpetaActualAlias);
    const url = base + '/api/drive/listar' + (folder ? '/' + encodeURIComponent(folder) : '');
    const resp = await fetchDrive(url);
    if (revision !== consultaDrive) return;
    if (!resp.ok) return mostrarErrorDrive(contenedor, avisoDrive(resp.status), reintentar);
    const data = await resp.json();
    if (revision !== consultaDrive) return;
    const items = data.files || data.items || [];

    if (items.length === 0) {
      contenedor.innerHTML = window.gdHTML(
        `<div class="p-6 text-center text-gray-400">No hay carpetas ni PDFs aquí.</div>`,
        contenedor.tagName,
      );
      return;
    }

    contenedor.innerHTML = '';
    items.forEach((item) => {
      const esCarpeta = item.mimeType === 'application/vnd.google-apps.folder';
      const aliasItem = registrarAliasCarpeta(item.id);
      const fila = document.createElement('div');
      fila.className = 'flex items-center justify-between px-4 py-2 hover:bg-slate-50 gap-2';

      const izq = document.createElement('div');
      izq.className = 'flex items-center gap-2 min-w-0 flex-1';

      const check = document.createElement('input');
      check.type = 'checkbox';
      check.checked = seleccionadosModal.has(aliasItem);
      check.className = 'cursor-pointer';
      check.onchange = () => {
        if (check.checked) {
          seleccionadosModal.set(aliasItem, { ...item, alias: aliasItem, carpeta: folder || 'raiz' });
        } else {
          seleccionadosModal.delete(aliasItem);
        }
        actualizarContadorDrive();
      };

      const nombre = document.createElement('span');
      nombre.className = 'truncate text-slate-800';
      nombre.textContent = `${esCarpeta ? '📁' : '📄'} ${item.name}`;

      izq.appendChild(check);
      izq.appendChild(nombre);
      fila.appendChild(izq);

      if (esCarpeta) {
        const btnAbrir = document.createElement('button');
        btnAbrir.type = 'button';
        btnAbrir.className = 'text-blue-600 hover:underline text-[11px] shrink-0 cursor-pointer';
        btnAbrir.textContent = 'Abrir →';
        btnAbrir.onclick = () => {
          historialCarpetas.push({
            alias: carpetaActualAlias,
            nombre: nombreCarpeta,
          });
          cargarContenidoCarpetaDrive(aliasItem, `${nombreCarpeta} / ${item.name}`);
        };
        fila.appendChild(btnAbrir);
      }

      contenedor.appendChild(fila);
    });

    actualizarContadorDrive();
  } catch (err) {
    if (revision === consultaDrive) mostrarErrorDrive(contenedor, avisoDrive(), reintentar);
  }
}

function volverCarpetaDrive() {
  const anterior = historialCarpetas.pop();
  if (anterior) {
    cargarContenidoCarpetaDrive(anterior.alias, anterior.nombre);
  }
}

function actualizarContadorDrive() {
  const el = document.getElementById('contadorSeleccionDrive');
  const confirmar = document.getElementById('btnConfirmarDrive');
  const probar = document.getElementById('btnProbarDrive');
  if (probar) probar.disabled = !seleccionadosModal.size;
  if (confirmar) confirmar.disabled = !seleccionadosModal.size;
  if (el) el.textContent = `${seleccionadosModal.size} seleccionados`;
}

async function importarSeleccionModalDrive(soloComprobar = false) {
  const seleccion = Array.from(seleccionadosModal.values());
  if (!seleccion.length) return;
  const revision = consultaDrive;
  const modal = document.getElementById('modalDrivePersonalizado');
  const aviso = document.getElementById('avisoDescargaDrive');
  const controles = modal.querySelectorAll('input, button:not(#cerrarModalDrive):not(#btnCancelarDrive)');
  const base = obtenerBaseBackendDrive();
  const vigentes = () => revision === consultaDrive;
  const pdfs = new Map();
  const archivos = [];
  let bytes = 0;
  let actual = '';
  try {
    controles.forEach((el) => { el.disabled = true; });
    aviso.textContent = 'Revisando selección…';
    for (const item of seleccion) {
      if (item.mimeType === 'application/vnd.google-apps.folder') {
        const items = await listarPdfsEnCarpeta(item.id);
        if (!vigentes()) return;
        for (const pdf of items) pdfs.set(pdf.id, { ...pdf, carpeta: item.id });
      } else if (item.mimeType === 'application/pdf') pdfs.set(item.id, item);
    }
    if (!pdfs.size) {
      aviso.textContent = 'No hay PDF en la selección.';
      return;
    }
    if (pdfs.size > 80) {
      aviso.textContent = 'Selecciona hasta 80 PDF por lote.';
      return;
    }
    for (const pdf of pdfs.values()) {
      actual = pdf.name;
      aviso.textContent = `Descargando ${archivos.length + 1} de ${pdfs.size} · ${actual}`;
      const ruta = encodeURIComponent(pdf.carpeta) + '/' + encodeURIComponent(pdf.id);
      const resp = await fetchDrive(base + '/api/drive/archivo/' + ruta, {
        headers: { Accept: 'application/pdf' }, signal: AbortSignal.timeout(45000),
      });
      if (!vigentes()) return;
      if (!resp.ok) {
        const detalle = await resp.json().catch(() => ({}));
        throw Object.assign(new Error(), { status: resp.status, motivo: detalle.motivo });
      }
      const blob = await resp.blob();
      if (!vigentes()) return;
      if (blob.type !== 'application/pdf' || !blob.size) throw Object.assign(new Error(), { status: 415 });
      bytes += blob.size;
      if (bytes > 8 * 1024 * 1024) {
        aviso.textContent = 'Divide la selección en lotes de hasta 8 MiB.';
        return;
      }
      const nombre = /\.pdf$/i.test(actual) ? actual : actual + '.pdf';
      archivos.push(new File([blob], nombre, { type: 'application/pdf' }));
    }
    if (soloComprobar) {
      aviso.textContent = `Descarga verificada para ${archivos.length} PDF. La cola sigue igual.`;
      return;
    }
    const input = document.getElementById('inputArchivoPdf');
    const dt = new DataTransfer();
    archivos.forEach((f) => dt.items.add(f));
    input.files = dt.files;
    cerrarModalDrive();
    input.dispatchEvent(new Event('change', { bubbles: true }));
  } catch (err) {
    if (!vigentes()) return;
    const mensaje = err.motivo === 'DESCARGA_RESTRINGIDA'
      ? 'Google Drive permite ver este PDF pero bloquea su descarga. Consulta al propietario.'
      : avisoDrive(err.status);
    aviso.textContent = (actual ? actual + ' · ' : '') + mensaje;
  } finally {
    // El selector se reutiliza al abrirlo. Restablecer también tras cancelar.
    if (vigentes() || modal.classList.contains('hidden')) {
      controles.forEach((el) => { el.disabled = false; });
      document.getElementById('btnVolverCarpetaDrive').disabled = !historialCarpetas.length;
      actualizarContadorDrive();
    }
  }
}

async function listarPdfsEnCarpeta(folder) {
  const base = obtenerBaseBackendDrive();
  const resp = await fetchDrive(`${base}/api/drive/pdfs/${encodeURIComponent(folder)}`);
  if (!resp.ok) throw Object.assign(new Error(), { status: resp.status });
  const json = await resp.json();
  return json.files || json.pdfs || [];
}
