//! Generic capability wrapper [`Guarded<T, P>`] requiring a proof `&P` to borrow `&T`.

use std::fmt;
use std::marker::PhantomData;

/// Owns a privileged handle `T` and only permits borrowing `&T` when presented with a
/// reference to a capability proof `P`.
///
/// Design properties:
/// - `inner` is private; there is no `into_inner`, `Deref`, or `AsRef`.
/// - `!Clone` and `!Copy` so the guard cannot be duplicated.
/// - `Debug` is redacted and never inspects `T`.
/// - `Send` / `Sync` whenever `T` is `Send` / `Sync` (independent of `P`).
/// - The returned `&'a T` is lifetime-bound to `_proof: &'a P`, so references to `T`
///   cannot outlive the proof's scope.
///
/// # Compile-time capability proofs
///
/// Accessing the inner field directly fails to compile:
/// ```compile_fail
/// use gateway_core::Guarded;
///
/// struct Proof;
/// let g: Guarded<u32, Proof> = Guarded::new(42);
/// let _ = g.inner;
/// ```
///
/// Presenting the wrong proof type fails to compile:
/// ```compile_fail
/// use gateway_core::Guarded;
///
/// struct OperatorProof;
/// struct WrongProof;
///
/// let g: Guarded<u32, OperatorProof> = Guarded::new(42);
/// let wrong = WrongProof;
/// let _ = g.access(&wrong);
/// ```
///
/// Cloning `Guarded` fails to compile:
/// ```compile_fail
/// use gateway_core::Guarded;
///
/// struct Proof;
/// let g: Guarded<u32, Proof> = Guarded::new(42);
/// let _ = g.clone();
/// ```
///
/// Escaping `&T` beyond the lifetime of `&P` fails to compile:
/// ```compile_fail
/// use gateway_core::Guarded;
///
/// struct Proof;
/// fn leak<'a>(g: &'a Guarded<u32, Proof>) -> &'a u32 {
///     let short_lived = Proof;
///     g.access(&short_lived)
/// }
/// ```
pub struct Guarded<T, P> {
    inner: T,
    _proof: PhantomData<fn(&P)>,
}

impl<T, P> Guarded<T, P> {
    /// Wraps `inner` so it can only be accessed with a `&P` proof.
    #[must_use]
    pub const fn new(inner: T) -> Self {
        Self {
            inner,
            _proof: PhantomData,
        }
    }

    /// Borrows `&T` for the shared lifetime of `self` and `_proof`.
    #[must_use]
    pub fn access<'a>(&'a self, _proof: &'a P) -> &'a T {
        &self.inner
    }
}

impl<T, P> fmt::Debug for Guarded<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guarded").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;

    struct TestProof;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn guarded_allows_access_with_proof_redacts_debug_and_is_send_sync() {
        let g: Guarded<String, TestProof> = Guarded::new("top-secret-handle".to_owned());
        let debug = format!("{g:?}");
        assert!(!debug.contains("top-secret-handle"));
        assert!(debug.contains("Guarded"));

        let proof = TestProof;
        assert_eq!(g.access(&proof), "top-secret-handle");

        // Send + Sync depends only on T, not on P (Rc<()> is !Send + !Sync).
        assert_send_sync::<Guarded<String, Rc<()>>>();
    }
}
