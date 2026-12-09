import { registrarEventoSeguridad } from './logger';

export const ROLES_VALIDOS = Object.freeze(['Visitante', 'Operador']);
export const ROL_DEFECTO = 'Visitante';

export const PERMISOS_POR_ROL = Object.freeze({
  Visitante: Object.freeze([
    'VER_ALERTAS',
    'VER_ZONAS',
  ]),
  Operador: Object.freeze([
    'VER_ALERTAS',
    'VER_ZONAS',
    'CREAR_ZONA',
    'MARCAR_ALERTA_REVISADA',
    'VER_SECURITY_LOGS',
  ]),
});

export function normalizarRol(rolEntrada) {
  if (typeof rolEntrada !== 'string') {
    return ROL_DEFECTO;
  }

  const rolLimpio = rolEntrada.trim();

  if (ROLES_VALIDOS.includes(rolLimpio)) {
    return rolLimpio;
  }

  return ROL_DEFECTO;
}

export function esOperador(rolEntrada) {
  const rolSeguro = normalizarRol(rolEntrada);
  return rolSeguro === 'Operador';
}

export function tienePermiso(rolEntrada, accionRequerida) {
  const rolSeguro = normalizarRol(rolEntrada);
  const listaPermisos = PERMISOS_POR_ROL[rolSeguro] ?? [];
  return listaPermisos.includes(accionRequerida);
}

export function exigirOperador(rolEntrada, contextoAccion = 'acción protegida') {
  const rolSeguro = normalizarRol(rolEntrada);

  if (rolSeguro !== 'Operador') {
    registrarEventoSeguridad(
      rolSeguro,
      'ACCESO_DENEGADO',
      `Intento no autorizado en: ${contextoAccion}`
    );

    return {
      permitido: false,
      rol: rolSeguro,
      mensajeError: 'Acceso denegado: esta acción requiere rol Operador.',
    };
  }

  return {
    permitido: true,
    rol: rolSeguro,
    mensajeError: null,
  };
}