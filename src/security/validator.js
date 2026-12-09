import { registrarEventoSeguridad } from './logger';

export const AMENAZAS_VALIDAS = Object.freeze([
  'sismo',
  'terremoto',
  'tormenta',
  'huracan',
  'temperatura',
]);

export const RANGOS_FISICOS = Object.freeze({
  latitud: Object.freeze({ min: -90, max: 90 }),
  longitud: Object.freeze({ min: -180, max: 180 }),
  mag_minima: Object.freeze({ min: 0, max: 10 }),
  tem_minima: Object.freeze({ min: -50, max: 60 }),
  viento_maximo: Object.freeze({ min: 0, max: 400 }),
});

const NOMBRE_MIN = 2;
const NOMBRE_MAX = 200;

// Lista blanca: letras (con tildes), números, espacios y signos básicos.
const NOMBRE_ZONA_OK = /^[\p{L}\p{N} .,'()-]+$/u;

// Solo para distinguir en el log un posible intento de inyección.
const PATRON_INYECCION = /<|>|javascript:|on\w+\s*=|--|\/\*|\*\/|;|\bunion\b|\bselect\b|\bdrop\b/i;

// Número decimal simple: sin hexadecimal, sin notación científica.
const NUMERO_DECIMAL = /^-?\d+(\.\d+)?$/;

// Limpia texto del usuario antes de guardarlo en security_logs
// (evita log injection y XSS almacenado si el panel lo muestra).
function sanitizarParaLog(texto, max = 50) {
  return String(texto)
    .slice(0, max)
    .replace(/[^\p{L}\p{N} ._-]/gu, '?');
}

export function esNumeroValido(valor) {
  if (typeof valor === 'number') {
    return Number.isFinite(valor);
  }

  if (typeof valor !== 'string') {
    // Rechaza null, undefined, boolean, arreglos, objetos, etc.
    return false;
  }

  const limpio = valor.trim();

  if (limpio.length === 0 || limpio.length > 30) {
    return false;
  }

  return NUMERO_DECIMAL.test(limpio);
}

export function validarRango(
  valor,
  minimo,
  maximo,
  nombreCampo = 'Campo',
  rolUsuario = 'Visitante'
) {
  if (!esNumeroValido(valor)) {
    registrarEventoSeguridad(
      rolUsuario,
      'INPUT_INVALIDO',
      `${nombreCampo} recibió un valor no numérico.`
    );

    return {
      valido: false,
      codigoError: 'INPUT_INVALIDO',
      mensaje: `${nombreCampo} debe ser un número válido.`,
    };
  }

  const numero = Number(valor);

  if (numero < minimo || numero > maximo) {
    registrarEventoSeguridad(
      rolUsuario,
      'RANGO_INVALIDO',
      `${nombreCampo} (${numero}) fuera del rango [${minimo}, ${maximo}].`
    );

    return {
      valido: false,
      codigoError: 'RANGO_INVALIDO',
      mensaje: `${nombreCampo} debe estar entre ${minimo} y ${maximo}.`,
    };
  }

  return {
    valido: true,
    valor: numero,
  };
}

export function validarNombreZona(nombre, rolUsuario = 'Visitante') {
  if (typeof nombre !== 'string') {
    registrarEventoSeguridad(
      rolUsuario,
      'INPUT_INVALIDO',
      'Nombre de zona no es de tipo string.'
    );

    return {
      valido: false,
      codigoError: 'INPUT_INVALIDO',
      mensaje: 'El nombre de la zona debe ser texto.',
    };
  }

  // Normaliza Unicode y colapsa espacios repetidos.
  const limpio = nombre.normalize('NFC').trim().replace(/\s+/g, ' ');

  if (limpio.length < NOMBRE_MIN || limpio.length > NOMBRE_MAX) {
    registrarEventoSeguridad(
      rolUsuario,
      'LONGITUD_INVALIDA',
      `Nombre de zona con longitud inválida (${limpio.length} caracteres).`
    );

    return {
      valido: false,
      codigoError: 'LONGITUD_INVALIDA',
      mensaje: `El nombre de la zona debe tener entre ${NOMBRE_MIN} y ${NOMBRE_MAX} caracteres.`,
    };
  }

  if (!NOMBRE_ZONA_OK.test(limpio)) {
    const esInyeccion = PATRON_INYECCION.test(limpio);

    registrarEventoSeguridad(
      rolUsuario,
      esInyeccion ? 'PATRON_PELIGROSO' : 'CARACTERES_INVALIDOS',
      `Nombre de zona rechazado: "${sanitizarParaLog(limpio)}"`
    );

    return {
      valido: false,
      codigoError: esInyeccion ? 'PATRON_PELIGROSO' : 'CARACTERES_INVALIDOS',
      mensaje:
        'El nombre de la zona solo puede tener letras, números, espacios y . , \' ( ) -',
    };
  }

  return {
    valido: true,
    valor: limpio,
  };
}

export function validarAmenaza(tipoAmenaza, rolUsuario = 'Visitante') {
  if (typeof tipoAmenaza !== 'string') {
    registrarEventoSeguridad(
      rolUsuario,
      'INPUT_INVALIDO',
      'Tipo de amenaza no es de tipo string.'
    );

    return {
      valido: false,
      codigoError: 'INPUT_INVALIDO',
      mensaje: 'El tipo de amenaza debe ser texto.',
    };
  }

  const normalizada = tipoAmenaza.trim().toLowerCase();

  if (!AMENAZAS_VALIDAS.includes(normalizada)) {
    registrarEventoSeguridad(
      rolUsuario,
      'AMENAZA_INVALIDA',
      `Tipo de amenaza no permitido: "${sanitizarParaLog(tipoAmenaza)}"`
    );

    return {
      valido: false,
      codigoError: 'AMENAZA_INVALIDA',
      mensaje: `Tipo de amenaza inválido. Permitidos: ${AMENAZAS_VALIDAS.join(', ')}.`,
    };
  }

  return {
    valido: true,
    valor: normalizada,
  };
}

export function validarCoordenadasZona(coordenadas = {}, rolUsuario = 'Visitante') {
  const { latitud, longitud } = coordenadas ?? {};

  const resLat = validarRango(
    latitud,
    RANGOS_FISICOS.latitud.min,
    RANGOS_FISICOS.latitud.max,
    'Latitud',
    rolUsuario
  );
  if (!resLat.valido) return resLat;

  const resLng = validarRango(
    longitud,
    RANGOS_FISICOS.longitud.min,
    RANGOS_FISICOS.longitud.max,
    'Longitud',
    rolUsuario
  );
  if (!resLng.valido) return resLng;

  return {
    valido: true,
    valor: {
      latitud: resLat.valor,
      longitud: resLng.valor,
    },
  };
}

// Valida los umbrales que el Operador configura para una zona.
// Solo valida los campos que vengan informados.
export function validarUmbrales(umbrales = {}, rolUsuario = 'Visitante') {
  const campos = [
    ['mag_minima', 'Magnitud mínima'],
    ['tem_minima', 'Temperatura mínima'],
    ['viento_maximo', 'Viento máximo'],
  ];

  const resultado = {};

  for (const [clave, etiqueta] of campos) {
    const valor = umbrales?.[clave];

    if (valor === undefined || valor === null || valor === '') continue;

    const res = validarRango(
      valor,
      RANGOS_FISICOS[clave].min,
      RANGOS_FISICOS[clave].max,
      etiqueta,
      rolUsuario
    );
    if (!res.valido) return res;

    resultado[clave] = res.valor;
  }

  return {
    valido: true,
    valor: resultado,
  };
}

// Valida todos los datos de una zona nueva en una sola llamada.
export function validarZonaCompleta(datos = {}, rolUsuario = 'Visitante') {
  const nombre = validarNombreZona(datos?.nombre, rolUsuario);
  if (!nombre.valido) return nombre;

  const amenaza = validarAmenaza(datos?.amenaza, rolUsuario);
  if (!amenaza.valido) return amenaza;

  const coords = validarCoordenadasZona(datos, rolUsuario);
  if (!coords.valido) return coords;

  const umbrales = validarUmbrales(datos, rolUsuario);
  if (!umbrales.valido) return umbrales;

  return {
    valido: true,
    valor: {
      nombre: nombre.valor,
      amenaza: amenaza.valor,
      ...coords.valor,
      ...umbrales.valor,
    },
  };
}
