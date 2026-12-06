//! Generic refined value wrapper [`Refined<T, P>`] enforcing a compile-time
//! type-level [`Predicate<T>`] at every construction and deserialization site.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::ops::Deref;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Invariant predicate checked before constructing a [`Refined<T, P>`].
///
/// Predicates own their own [`Error`](Self::Error) type so Layer 1 crates can
/// define domain-specific refined types without expanding `gateway-core` error enums.
pub trait Predicate<T>: Sized {
    /// Validation error returned when a value violates this predicate.
    type Error: fmt::Display;

    /// Validates (and optionally canonicalizes) a value of type `T`.
    fn validate(value: T) -> Result<T, Self::Error>;

    /// Parses and validates a raw string before constructing `T`.
    ///
    /// Predicates wrapping types whose `FromStr` normalizes syntax (such as `url::Url`)
    /// should override `parse_raw` to reject forbidden raw syntax before parsing.
    fn parse_raw(raw: &str) -> Result<T, Self::Error>
    where
        T: FromStr,
        T::Err: Into<Self::Error>,
    {
        Self::validate(raw.parse::<T>().map_err(Into::into)?)
    }
}

/// A value of type `T` statically proven to satisfy predicate `P`.
///
/// The inner field is private: a `Refined<T, P>` can only be constructed through
/// [`Refined::new`], [`Refined::parse`], [`FromStr`], [`TryFrom`], or validated
/// [`Deserialize`].
///
/// ```compile_fail
/// use gateway_core::{EndpointName, EndpointNamePred, Refined};
///
/// // Inner field is private; cannot bypass predicate validation.
/// let forged: EndpointName = Refined {
///     inner: "../escape".to_owned(),
///     _pred: std::marker::PhantomData::<fn() -> EndpointNamePred>,
/// };
/// # let _ = forged;
/// ```
pub struct Refined<T, P: Predicate<T>> {
    inner: T,
    _pred: PhantomData<fn() -> P>,
}

impl<T, P: Predicate<T>> Refined<T, P> {
    /// Validates `value` with `P::validate` and wraps it on success.
    pub fn new(value: T) -> Result<Self, P::Error> {
        P::validate(value).map(|inner| Self {
            inner,
            _pred: PhantomData,
        })
    }

    /// Parses and validates a raw string via `P::parse_raw`.
    pub fn parse(raw: &str) -> Result<Self, P::Error>
    where
        T: FromStr,
        T::Err: Into<P::Error>,
    {
        P::parse_raw(raw).map(|inner| Self {
            inner,
            _pred: PhantomData,
        })
    }

    /// Borrows the validated inner value.
    #[must_use]
    pub fn inner(&self) -> &T {
        &self.inner
    }

    /// Consumes the wrapper and returns the validated inner value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<P: Predicate<String>> Refined<String, P> {
    /// Borrows the validated inner string as a `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.inner
    }
}

impl<T: Clone, P: Predicate<T>> Clone for Refined<T, P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _pred: PhantomData,
        }
    }
}

impl<T: Copy, P: Predicate<T>> Copy for Refined<T, P> {}

impl<T: PartialEq, P: Predicate<T>> PartialEq for Refined<T, P> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<T: Eq, P: Predicate<T>> Eq for Refined<T, P> {}

impl<T: PartialOrd, P: Predicate<T>> PartialOrd for Refined<T, P> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.inner.partial_cmp(&other.inner)
    }
}

impl<T: Ord, P: Predicate<T>> Ord for Refined<T, P> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.inner.cmp(&other.inner)
    }
}

impl<T: Hash, P: Predicate<T>> Hash for Refined<T, P> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
    }
}

impl<T: fmt::Debug, P: Predicate<T>> fmt::Debug for Refined<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl<T: fmt::Display, P: Predicate<T>> fmt::Display for Refined<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl<T, P: Predicate<T>> Deref for Refined<T, P> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T, P: Predicate<T>> AsRef<T> for Refined<T, P> {
    fn as_ref(&self) -> &T {
        &self.inner
    }
}

impl<P: Predicate<String>> AsRef<str> for Refined<String, P> {
    fn as_ref(&self) -> &str {
        &self.inner
    }
}

impl<P: Predicate<String>> Borrow<str> for Refined<String, P> {
    fn borrow(&self) -> &str {
        &self.inner
    }
}

impl<T: FromStr, P: Predicate<T>> FromStr for Refined<T, P>
where
    T::Err: Into<P::Error>,
{
    type Err = P::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<P: Predicate<String>> TryFrom<&str> for Refined<String, P>
where
    std::convert::Infallible: Into<P::Error>,
{
    type Error = P::Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl<P: Predicate<String>> TryFrom<String> for Refined<String, P> {
    type Error = P::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<T: fmt::Display, P: Predicate<T>> Serialize for Refined<T, P> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.inner)
    }
}

impl<'de, T: FromStr, P: Predicate<T>> Deserialize<'de> for Refined<T, P>
where
    T::Err: Into<P::Error>,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::convert::Infallible;

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    struct NonEmptyErr;

    impl fmt::Display for NonEmptyErr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("must be non-empty")
        }
    }

    impl From<Infallible> for NonEmptyErr {
        fn from(never: Infallible) -> Self {
            match never {}
        }
    }

    // Intentionally derives NO traits to verify Refined<T, P> does not impose trait bounds on P.
    struct NonEmptyPred;

    impl Predicate<String> for NonEmptyPred {
        type Error = NonEmptyErr;

        fn validate(value: String) -> Result<String, Self::Error> {
            if value.is_empty() {
                Err(NonEmptyErr)
            } else {
                Ok(value)
            }
        }
    }

    type NonEmpty = Refined<String, NonEmptyPred>;

    #[test]
    fn refined_traits_and_serde_enforce_predicate() {
        let a = NonEmpty::parse("alpha").unwrap();
        let b = NonEmpty::new("beta".to_owned()).unwrap();
        assert_eq!(a.as_str(), "alpha");
        assert_eq!(&*a, "alpha");
        assert_eq!(<NonEmpty as AsRef<str>>::as_ref(&a), "alpha");
        assert_eq!(a.to_string(), "alpha");
        assert!(a < b);
        assert_eq!(a.clone(), a);
        assert_eq!(a.clone().into_inner(), "alpha");

        let mut map = BTreeMap::new();
        map.insert(a.clone(), 1u8);
        assert_eq!(map.get("alpha"), Some(&1u8));

        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(json, "\"alpha\"");
        let back: NonEmpty = serde_json::from_str(&json).unwrap();
        assert_eq!(back, a);

        assert!(serde_json::from_str::<NonEmpty>("\"\"").is_err());
        assert_eq!(NonEmpty::parse(""), Err(NonEmptyErr));
    }
}
