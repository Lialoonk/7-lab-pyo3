use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
    Argon2,
};
use pyo3::prelude::*;

/// A Python module implemented in Rust.
#[pymodule]
mod password_hasher {
    use super::*;

    /// Hash a password using Argon2 algorithm
    #[pyfunction]
    fn hash_password(password: &str) -> PyResult<String> {
        let salt = SaltString::generate(&mut OsRng);
        // Argon2 with default parameters (Argon2id v19)
        let argon2 = Argon2::default();
        // Hash password to PHC string ($argon2id$v=19$...)
        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?
            .to_string();
        Ok(password_hash)
    }
}
