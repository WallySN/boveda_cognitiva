use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Representa una clave simétrica de 256 bits (32 bytes).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; 32]);

impl MasterKey {
    #[inline]
    pub fn new(raw: [u8; 32]) -> Self {
        Self(raw)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Errores específicos del subsistema criptográfico.
#[derive(Debug)]
pub enum CryptoError {
    DerivationFailed(String),
    EncryptionFailed(String),
    DecryptionFailed,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DerivationFailed(e) => write!(f, "Fallo en derivación KDF: {e}"),
            Self::EncryptionFailed(e) => write!(f, "Fallo de cifrado AEAD: {e}"),
            Self::DecryptionFailed => {
                write!(f, "Fallo de descifrado: autenticación MAC inválida o datos corruptos")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

/// Genera un salt criptográficamente seguro de 16 bytes (128 bits)
/// obtenido de la fuente de entropía del sistema operativo.
pub fn generate_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Deriva una `MasterKey` de 256 bits a partir de una contraseña y un salt usando Argon2id.
///
/// Parámetros calibrados para ARM64 / recursos restringidos:
/// - Memoria: 32 MiB (32768 KiB)
/// - Iteraciones (tiempo): 3
/// - Paralelismo: 2 carriles (lanes/threads)
pub fn derive_master_key(password: &[u8], salt: &[u8; 16]) -> Result<MasterKey, CryptoError> {
    // 32 MiB de memoria, 3 iteraciones, 2 hilos de paralelismo, salida de 32 bytes
    let params = Params::new(32 * 1024, 3, 2, Some(32))
        .map_err(|e| CryptoError::DerivationFailed(format!("Parámetros Argon2id inválidos: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut derived_bytes = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut derived_bytes)
        .map_err(|e| CryptoError::DerivationFailed(format!("Error de computación KDF: {e}")))?;

    // Empaquetamos inmediatamente los bytes en nuestro tipo con protección ZeroizeOnDrop
    Ok(MasterKey::new(derived_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_master_key_zeroization_on_drop() {
        let ptr: *const u8;
        {
            let key = MasterKey::new([0xFFu8; 32]);
            ptr = key.as_bytes().as_ptr();
            assert_eq!(key.as_bytes(), &[0xFFu8; 32]);
        }

        unsafe {
            let cleared = std::slice::from_raw_parts(ptr, 32);
            assert_eq!(
                cleared,
                &[0x00u8; 32],
                "Fallo de seguridad: la clave no se sanitizó en RAM"
            );
        }
    }

    #[test]
    fn test_kdf_derivation_determinism_and_uniqueness() {
        let password = b"saul_master_password_2026!";
        let salt1 = generate_salt();
        let salt2 = generate_salt();

        // 1. Determinismo: la misma clave + el mismo salt DEBE dar el mismo resultado
        let key1_a = derive_master_key(password, &salt1).expect("Derivación fallida");
        let key1_b = derive_master_key(password, &salt1).expect("Derivación fallida");
        assert_eq!(key1_a.as_bytes(), key1_b.as_bytes(), "KDF no determinista con mismo salt");

        // 2. Unicidad: la misma clave con diferente salt DEBE producir claves completamente distintas
        let key2 = derive_master_key(password, &salt2).expect("Derivación fallida");
        assert_ne!(key1_a.as_bytes(), key2.as_bytes(), "Colisión o falta de entropía en salt");

        // 3. Diferente contraseña con mismo salt DEBE producir claves distintas
        let key3 = derive_master_key(b"otra_password", &salt1).expect("Derivación fallida");
        assert_ne!(key1_a.as_bytes(), key3.as_bytes());
    }
}