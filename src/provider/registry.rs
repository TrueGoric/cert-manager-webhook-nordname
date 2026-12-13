use std::collections::BTreeMap;
use std::sync::Arc;

use thiserror::Error;

use super::DnsProvider;

/// Solver-name to provider mapping. cert-manager selects an entry by setting
/// `solverName` in the Issuer's webhook configuration; the name also becomes
/// the API resource in the aggregated API path.
#[derive(Default, Clone)]
pub struct ProviderRegistry {
    providers: BTreeMap<String, Arc<dyn DnsProvider>>,
}

impl std::fmt::Debug for ProviderRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderRegistry")
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, provider: Arc<dyn DnsProvider>) -> Result<(), RegistryError> {
        self.register_as(provider.name().to_owned(), provider)
    }

    /// Register a provider under an explicit name. This lets the deployment
    /// expose the same implementation under a different `solverName` without
    /// changing the provider code.
    pub fn register_as(
        &mut self,
        name: String,
        provider: Arc<dyn DnsProvider>,
    ) -> Result<(), RegistryError> {
        if name.is_empty() {
            return Err(RegistryError::EmptyName);
        }
        if self.providers.contains_key(&name) {
            return Err(RegistryError::Duplicate(name));
        }
        self.providers.insert(name, provider);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn DnsProvider>> {
        self.providers.get(name).cloned()
    }

    pub fn names(&self) -> Vec<String> {
        self.providers.keys().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegistryError {
    #[error("a DNS provider name must not be empty")]
    EmptyName,
    #[error("a DNS provider named {0:?} is already registered")]
    Duplicate(String),
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use super::*;
    use crate::provider::{ProviderError, TxtRecord};

    struct Fake(&'static str);

    #[async_trait]
    impl DnsProvider for Fake {
        fn name(&self) -> &str {
            self.0
        }

        async fn present(&self, _record: &TxtRecord) -> Result<(), ProviderError> {
            Ok(())
        }

        async fn cleanup(&self, _record: &TxtRecord) -> Result<(), ProviderError> {
            Ok(())
        }
    }

    #[test]
    fn registers_and_looks_up_providers() {
        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(Fake("nordname"))).unwrap();
        registry.register(Arc::new(Fake("other"))).unwrap();
        assert_eq!(registry.names(), vec!["nordname", "other"]);
        assert_eq!(registry.get("nordname").unwrap().name(), "nordname");
        assert!(registry.get("missing").is_none());
    }

    #[test]
    fn rejects_duplicate_names() {
        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(Fake("nordname"))).unwrap();
        let err = registry
            .register(Arc::new(Fake("nordname")))
            .expect_err("duplicate");
        assert_eq!(err, RegistryError::Duplicate("nordname".to_owned()));
    }
}
