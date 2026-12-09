//! Check collection sizes before allocating group messages.
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt, marker::PhantomData};
pub(crate) fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>, const N: usize>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    struct Bounded<T, const N: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for Bounded<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {N} items")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
            if a.size_hint().is_some_and(|n| n > N) {
                return Err(A::Error::custom("group list too long"));
            }
            let mut out = Vec::new();
            while let Some(v) = a.next_element()? {
                if out.len() == N {
                    return Err(A::Error::custom("group list too long"));
                }
                out.push(v);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Bounded::<T, N>(PhantomData))
}
pub(crate) fn map<
    'de,
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
    const N: usize,
>(
    d: D,
) -> Result<BTreeMap<K, V>, D::Error> {
    struct Bounded<K, V, const N: usize>(PhantomData<(K, V)>);
    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>, const N: usize> Visitor<'de>
        for Bounded<K, V, N>
    {
        type Value = BTreeMap<K, V>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {N} distinct entries")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
            if a.size_hint().is_some_and(|n| n > N) {
                return Err(A::Error::custom("group history too long"));
            }
            let mut out = BTreeMap::new();
            while let Some((k, v)) = a.next_entry()? {
                if out.len() == N || out.insert(k, v).is_some() {
                    return Err(A::Error::custom("invalid group history"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Bounded::<K, V, N>(PhantomData))
}
pub(crate) fn name<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = <&str>::deserialize(d)?;
    if s.len() > 96 || s.chars().any(char::is_control) {
        return Err(D::Error::custom("invalid group display name"));
    }
    Ok(s.into())
}
pub(crate) fn secret<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let b = <&[u8]>::deserialize(d)?;
    if b.len() > crate::identity::MAX_NETWORK_SECRET_LEN {
        return Err(D::Error::custom("invalid network secret length"));
    }
    Ok(b.to_owned())
}
