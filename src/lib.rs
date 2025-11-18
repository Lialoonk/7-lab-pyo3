use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use pyo3::prelude::*;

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

    /// Verify a password against a stored hash
    #[pyfunction]
    fn verify_password(password: &str, password_hash: &str) -> PyResult<bool> {
        let parsed_hash = PasswordHash::new(password_hash)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let is_valid = Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok();

        Ok(is_valid)
    }
}
