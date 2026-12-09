import { supabase } from '../database/supaBaseClient';

export const ROLES_LOG_VALIDOS = ['Visitante', 'Operador'];

export const EVENTOS_CONOCIDOS = [
  // Acceso y roles
  'ACCESO_DENEGADO',
  'ROL_INVALIDO',
  // Validación de entradas (validator.js)
  'INPUT_INVALIDO',
  'RANGO_INVALIDO',
  'TIPO_INVALIDO',
  'LONGITUD_INVALIDA',
  'PATRON_PELIGROSO',
  'CARACTERES_INVALIDOS',
  'AMENAZA_INVALIDA',
  'RIESGO_INVALIDO',
  // Base de datos (queries.js)
  'DB_INSERT_ERROR',
  'DB_UPDATE_ERROR',
  // Otros
  'ERROR_API',
  'ERROR_SISTEMA',
];

// Evita llenar la tabla con el mismo evento repetido en pocos segundos.
const VENTANA_ANTIRREPETICION_MS = 2000;
const ultimosEventos = new Map();

function limpiarTextoLog(texto, maxLongitud = 500) {
  if (typeof texto !== 'string') return 'Sin detalle registrado';

  const limpio = texto
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .trim()
    .slice(0, maxLongitud);

  return limpio.length > 0 ? limpio : 'Detalle vacío';
}

function esRepetido(registro) {
  const clave = `${registro.rol_usuario}|${registro.tipo_evento}|${registro.detalle_bloqueo}`;
  const ahora = Date.now();
  const anterior = ultimosEventos.get(clave);

  ultimosEventos.set(clave, ahora);

  // Limpieza simple para que el Map no crezca sin límite.
  if (ultimosEventos.size > 200) {
    for (const [k, t] of ultimosEventos) {
      if (ahora - t > VENTANA_ANTIRREPETICION_MS) ultimosEventos.delete(k);
    }
  }

  return anterior !== undefined && ahora - anterior < VENTANA_ANTIRREPETICION_MS;
}

export function registrarEventoSeguridad(rol, tipoEvento, detalleBloqueo) {
  const rolSeguro = ROLES_LOG_VALIDOS.includes(rol) ? rol : 'Visitante';

  const eventoLimpio =
    typeof tipoEvento === 'string' ? tipoEvento.trim().toUpperCase() : '';
  const eventoSeguro = EVENTOS_CONOCIDOS.includes(eventoLimpio)
    ? eventoLimpio
    : 'ERROR_SISTEMA';

  const registro = {
    rol_usuario: rolSeguro,
    tipo_evento: eventoSeguro,
    detalle_bloqueo: limpiarTextoLog(detalleBloqueo),
  };

  if (esRepetido(registro)) return;

  // Solo se muestra en consola durante el desarrollo (Vite), nunca en producción.
  if (import.meta.env?.DEV) {
    console.warn('[SECURITY LOG]', registro);
  }

  // Guardado en la base. No se espera (fire-and-forget) y nunca lanza errores
  // ni vuelve a llamar a registrarEventoSeguridad, para evitar bucles.
  // No se encadena .select(): el Visitante puede insertar pero no leer logs.
  try {
    supabase
      .from('security_logs')
      .insert(registro)
      .then(({ error }) => {
        if (error && import.meta.env?.DEV) {
          console.error('[SECURITY LOG] No se pudo guardar:', error.message);
        }
      })
      .catch(() => {});
  } catch {
    // El registro de seguridad nunca debe romper la aplicación.
  }
}