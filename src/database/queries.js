import { supabase } from './supaBaseClient';
import {
  exigirOperador,
  normalizarRol,
} from '../security/roles';
import {
  AMENAZAS_VALIDAS,
  RANGOS_FISICOS,
  validarAmenaza,
  validarRango,
  validarZonaCompleta,
} from '../security/validator';
import { registrarEventoSeguridad } from '../security/logger';

const NIVELES_RIESGO_VALIDOS = Object.freeze(['bajo', 'medio', 'alto', 'critico']);

function respuestaOk(data) {
  return { ok: true, data, error: null, codigoError: null };
}

function respuestaError(error, codigoError = 'QUERY_ERROR', data = null) {
  return { ok: false, data, error, codigoError };
}

function resolverRolDesdeAuth(rolOpcional) {
  if (rolOpcional) {
    return normalizarRol(rolOpcional);
  }
  return 'Visitante';
}

export async function obtenerRolSesionActual() {
  const { data, error } = await supabase.auth.getUser();

  if (error || !data?.user) {
    return 'Visitante';
  }

  const rolMetadata = data.user.app_metadata?.rol;
  return normalizarRol(rolMetadata);
}

// ==========================================
// 1. ZONAS VIGILADAS
// ==========================================

export async function obtenerZonas({ soloActivas = false } = {}) {
  let query = supabase
    .from('zonas_vigiladas')
    .select('*')
    .order('creado_en', { ascending: false });

  if (soloActivas) {
    query = query.eq('activo', true);
  }

  const { data, error } = await query;

  if (error) {
    return respuestaError(error.message, 'DB_SELECT_ZONAS');
  }

  return respuestaOk(data ?? []);
}

export async function crearZona(datosZona = {}, rolEntrada = null) {
  const rol = rolEntrada ? normalizarRol(rolEntrada) : await obtenerRolSesionActual();
  const authCheck = exigirOperador(rol, 'crearZona');

  if (!authCheck.permitido) {
    return respuestaError(authCheck.mensajeError, 'ACCESO_DENEGADO');
  }

  // validarZonaCompleta exige 'amenaza' para validar; si no viene, usamos 'sismo' solo para pasar la validación de zona
  const datosParaValidar = {
    ...datosZona,
    amenaza: datosZona?.amenaza ?? AMENAZAS_VALIDAS[0],
  };

  const validacion = validarZonaCompleta(datosParaValidar, rol);
  if (!validacion.valido) {
    return respuestaError(validacion.mensaje, validacion.codigoError);
  }

  const v = validacion.valor;

  const payload = {
    nombre_zona: v.nombre,
    latitud: v.latitud,
    longitud: v.longitud,
    mag_minima: v.mag_minima ?? RANGOS_FISICOS.mag_minima.min,
    tem_minima: v.tem_minima ?? RANGOS_FISICOS.tem_minima.min,
    viento_maximo: v.viento_maximo ?? RANGOS_FISICOS.viento_maximo.max,
    activo: typeof datosZona?.activo === 'boolean' ? datosZona.activo : true,
  };

  const { data, error } = await supabase
    .from('zonas_vigiladas')
    .insert(payload)
    .select()
    .single();

  if (error) {
    registrarEventoSeguridad(rol, 'DB_INSERT_ERROR', `Fallo al crear zona: ${error.message}`);
    return respuestaError(error.message, 'DB_INSERT_ZONA');
  }

  return respuestaOk(data);
}

export async function actualizarZona(idZona, cambios = {}, rolEntrada = null) {
  const rol = rolEntrada ? normalizarRol(rolEntrada) : await obtenerRolSesionActual();
  const authCheck = exigirOperador(rol, 'actualizarZona');

  if (!authCheck.permitido) {
    return respuestaError(authCheck.mensajeError, 'ACCESO_DENEGADO');
  }

  const idValido = validarRango(idZona, 1, 2147483647, 'ID de zona', rol);
  if (!idValido.valido) {
    return respuestaError(idValido.mensaje, idValido.codigoError);
  }

  const validacion = validarZonaCompleta(
    {
      nombre: cambios.nombre_zona ?? cambios.nombre,
      amenaza: cambios.amenaza ?? AMENAZAS_VALIDAS[0],
      latitud: cambios.latitud,
      longitud: cambios.longitud,
      mag_minima: cambios.mag_minima,
      tem_minima: cambios.tem_minima,
      viento_maximo: cambios.viento_maximo,
    },
    rol
  );

  if (!validacion.valido) {
    return respuestaError(validacion.mensaje, validacion.codigoError);
  }

  const payload = {
    nombre_zona: validacion.valor.nombre,
    latitud: validacion.valor.latitud,
    longitud: validacion.valor.longitud,
  };

  if (validacion.valor.mag_minima !== undefined) payload.mag_minima = validacion.valor.mag_minima;
  if (validacion.valor.tem_minima !== undefined) payload.tem_minima = validacion.valor.tem_minima;
  if (validacion.valor.viento_maximo !== undefined) payload.viento_maximo = validacion.valor.viento_maximo;
  if (typeof cambios.activo === 'boolean') payload.activo = cambios.activo;

  const { data, error } = await supabase
    .from('zonas_vigiladas')
    .update(payload)
    .eq('id_zonas', idValido.valor)
    .select()
    .single();

  if (error) {
    registrarEventoSeguridad(rol, 'DB_UPDATE_ERROR', `Fallo al actualizar zona ${idValido.valor}: ${error.message}`);
    return respuestaError(error.message, 'DB_UPDATE_ZONA');
  }

  return respuestaOk(data);
}

// ==========================================
// 2. ALERTAS DETECTADAS
// ==========================================

export async function obtenerAlertas({ soloNoRevisadas = false, limite = 100 } = {}) {
  let query = supabase
    .from('alertas_detectadas')
    .select(`
      *,
      zonas_vigiladas (
        id_zonas,
        nombre_zona,
        latitud,
        longitud
      )
    `)
    .order('detectado_en', { ascending: false })
    .limit(limite);

  if (soloNoRevisadas) {
    query = query.eq('revisado', false);
  }

  const { data, error } = await query;

  if (error) {
    return respuestaError(error.message, 'DB_SELECT_ALERTAS');
  }

  return respuestaOk(data ?? []);
}

export async function crearAlerta(datosAlerta = {}, rolEntrada = null) {
  const rol = rolEntrada ? normalizarRol(rolEntrada) : await obtenerRolSesionActual();
  const authCheck = exigirOperador(rol, 'crearAlerta');

  if (!authCheck.permitido) {
    return respuestaError(authCheck.mensajeError, 'ACCESO_DENEGADO');
  }

  const amenazaRes = validarAmenaza(datosAlerta.tipo_amenaza, rol);
  if (!amenazaRes.valido) {
    return respuestaError(amenazaRes.mensaje, amenazaRes.codigoError);
  }

  const valorRes = validarRango(
    datosAlerta.valor_medido,
    -100,
    10000,
    'Valor medido',
    rol
  );
  if (!valorRes.valido) {
    return respuestaError(valorRes.mensaje, valorRes.codigoError);
  }

  const riesgoLimpio = String(datosAlerta.nivel_riesgo ?? '').trim().toLowerCase();
  if (!NIVELES_RIESGO_VALIDOS.includes(riesgoLimpio)) {
    registrarEventoSeguridad(
      rol,
      'RIESGO_INVALIDO',
      `Nivel de riesgo no permitido: ${riesgoLimpio}`
    );
    return respuestaError(
      `Nivel de riesgo inválido. Permitidos: ${NIVELES_RIESGO_VALIDOS.join(', ')}.`,
      'RIESGO_INVALIDO'
    );
  }

  let idZonaValido = null;
  if (datosAlerta.id_zonas !== undefined && datosAlerta.id_zonas !== null) {
    const zonaRes = validarRango(datosAlerta.id_zonas, 1, 2147483647, 'ID de zona', rol);
    if (!zonaRes.valido) {
      return respuestaError(zonaRes.mensaje, zonaRes.codigoError);
    }
    idZonaValido = zonaRes.valor;
  }

  const payload = {
    id_zonas: idZonaValido,
    tipo_amenaza: amenazaRes.valor,
    valor_medido: valorRes.valor,
    nivel_riesgo: riesgoLimpio,
    revisado: false,
  };

  const { data, error } = await supabase
    .from('alertas_detectadas')
    .insert(payload)
    .select()
    .single();

  if (error) {
    registrarEventoSeguridad(rol, 'DB_INSERT_ERROR', `Fallo al crear alerta: ${error.message}`);
    return respuestaError(error.message, 'DB_INSERT_ALERTA');
  }

  return respuestaOk(data);
}

export async function marcarAlertaRevisada(idAlerta, revisado = true, rolEntrada = null) {
  const rol = rolEntrada ? normalizarRol(rolEntrada) : await obtenerRolSesionActual();
  const authCheck = exigirOperador(rol, 'marcarAlertaRevisada');

  if (!authCheck.permitido) {
    return respuestaError(authCheck.mensajeError, 'ACCESO_DENEGADO');
  }

  const idRes = validarRango(idAlerta, 1, 2147483647, 'ID de alerta', rol);
  if (!idRes.valido) {
    return respuestaError(idRes.mensaje, idRes.codigoError);
  }

  const { data, error } = await supabase
    .from('alertas_detectadas')
    .update({ revisado: Boolean(revisado) })
    .eq('id_alertas', idRes.valor)
    .select()
    .single();

  if (error) {
    registrarEventoSeguridad(rol, 'DB_UPDATE_ERROR', `Fallo al actualizar alerta ${idRes.valor}: ${error.message}`);
    return respuestaError(error.message, 'DB_UPDATE_ALERTA');
  }

  return respuestaOk(data);
}

// ==========================================
// 3. SECURITY LOGS
// ==========================================

export async function obtenerSecurityLogs({ limite = 100 } = {}, rolEntrada = null) {
  const rol = rolEntrada ? normalizarRol(rolEntrada) : await obtenerRolSesionActual();
  const authCheck = exigirOperador(rol, 'obtenerSecurityLogs');

  if (!authCheck.permitido) {
    return respuestaError(authCheck.mensajeError, 'ACCESO_DENEGADO');
  }

  const { data, error } = await supabase
    .from('security_logs')
    .select('*')
    .order('fecha_evento', { ascending: false })
    .limit(limite);

  if (error) {
    return respuestaError(error.message, 'DB_SELECT_LOGS');
  }

  return respuestaOk(data ?? []);
}