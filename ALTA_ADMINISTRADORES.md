# Altas de usuarios y administradores

## Solicitudes públicas

Abre Usuarios → Solicitudes pendientes. Pulsa Actualizar si el panel ya estaba abierto. Una solicitud de usuario o lector permanece visible durante 24 horas. Verifica su correo y rol, ajusta el nombre si corresponde y pulsa Aprobar o Rechazar. Solo el titular aprobado recibe el enlace para elegir su contraseña. Si falla la entrega al proveedor, se puede reintentar la aprobación. No se envía correo al administrador.

## Invitaciones por correo

En Usuarios, escribe un identificador y el correo de la persona. Para usuario o lector pulsa Invitar y el destinatario elegirá su propia contraseña desde el enlace.

Para un administrador, define también una contraseña temporal única y confirma tu contraseña de administrador. La temporal debe tener al menos 15 caracteres, cinco distintos como mínimo y no exceder 72 bytes. Entrégala por un canal separado. El destinatario tiene 30 minutos para abrir el enlace e introducir esa contraseña. El gestor muestra el QR solo tras esta verificación. El enlace queda consumido y el QR vence en cinco minutos. Tras confirmar los seis dígitos, el titular debe esperar al próximo código, iniciar sesión y cambiar la contraseña. Cerrar la pantalla del QR antes de confirmarlo obliga a solicitar otra invitación.

## Alta presencial sin correo

Desde la pestaña Usuarios, elige administrador, escribe el identificador nuevo y una contraseña inicial diferente de la tuya. Confirma tu contraseña actual y pulsa **Generar QR**. Pide al titular de la cuenta que escanee el QR directamente con su teléfono. Trátalo como una contraseña. No lo imprimas ni lo envíes por correo o mensajería.

Introduce los seis dígitos del teléfono nuevo y pulsa **Confirmar y crear**. El QR vence en cinco minutos. Tras cinco errores, una cancelación o el cierre de sesión hay que empezar otra vez. Solo se admite una solicitud pendiente por sesión. No se crea la cuenta hasta verificar el código. Al ingresar se debe esperar al siguiente código y cambiar la contraseña temporal.

Se mantienen tres administradores activos como máximo. Si están ocupados los tres lugares, revisa los usuarios antes de desactivar una cuenta desde el panel. La actualización no elimina, reactiva ni degrada cuentas. Las cuentas anteriores sin un segundo factor configurado siguen requiriendo atención del responsable del servicio. Esta función no reemplaza autenticadores ya vinculados.

## Publicación

- Publica el backend y la interfaz de la misma revisión. Conserva el proxy de Vercel y el origen de Render. La ruta de trabajo del backend es `gestordocumental/GestorDocumental/backend-node`. Instala las dependencias con `npm ci` y arranca con `npm start`.
- Conserva los valores actuales de `ADMIN_TOTP_JSON` y `SESSION_SECRET`. El primero permite ingresar a los administradores ya configurados. Las altas mediante QR funcionan sin editar variables en cada alta.
- El primer arranque comprueba y crea solo las tablas nuevas `gd_autenticadores`, `gd_altas_admin` y `gd_invitaciones_admin`. Si la cuenta de ejecución no tiene permiso de creación, ejecuta previamente `npm run migrate` con la cuenta de migraciones y copia de seguridad. Mantén las tablas antiguas, incluida `gd_sesiones`.
- Las semillas se cifran mediante AES-256-GCM con una clave derivada de `SESSION_SECRET` mediante HKDF. Guarda una copia recuperable de ese secreto fuera de la base de datos. Rotarlo sin migrar previamente el cifrado inutilizaría los autenticadores nuevos. No guardes el secreto en Git. No registres cuerpos de peticiones, respuestas ni imágenes de alta.
- Para verificar, ejecuta `npm test` y, en una base local de pruebas vacía con nombre terminado en `_test`, `npm run migrate` y `npm run test:db`. Comprueba el acceso del administrador previo y una alta con un teléfono de prueba. El endpoint de salud por sí solo no verifica el flujo de QR.
- Si reviertes el código, conserva las tablas y los secretos. La versión anterior no reconoce los autenticadores nuevos. Mantén disponible al menos una cuenta verificada con el método anterior.
