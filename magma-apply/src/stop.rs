use std::sync::Arc;
use std::time::Duration;

use magma_cty::DynamicValue;
use magma_plugin::provider::{
    PlannedChange, Provider, ProviderError, ProviderSchema, ProviderStop,
};
use tokio::sync::watch;

pub const DEFAULT_STOP_REPLY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct Stopper(Arc<watch::Sender<bool>>);

#[derive(Debug, Clone)]
pub struct StopSignal(watch::Receiver<bool>);

impl Default for Stopper {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }
}

impl Stopper {
    pub fn raise(&self) {
        self.0.send_replace(true);
    }

    #[must_use]
    pub fn signal(&self) -> StopSignal {
        StopSignal(self.0.subscribe())
    }
}

impl StopSignal {
    #[must_use]
    pub fn is_raised(&self) -> bool {
        *self.0.borrow()
    }

    pub async fn raised(&self) {
        let mut rx = self.0.clone();
        if rx.wait_for(|raised| *raised).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub(crate) struct StoppingProvider {
    inner: Box<dyn Provider>,
    signal: StopSignal,
    reply: Duration,
}

impl StoppingProvider {
    pub(crate) fn new(inner: Box<dyn Provider>, signal: StopSignal, reply: Duration) -> Self {
        Self {
            inner,
            signal,
            reply,
        }
    }
}

#[async_trait::async_trait]
impl Provider for StoppingProvider {
    fn stopper(&self) -> Option<Arc<dyn ProviderStop>> {
        self.inner.stopper()
    }

    async fn get_schema(&mut self) -> Result<ProviderSchema, ProviderError> {
        self.inner.get_schema().await
    }

    async fn configure(
        &mut self,
        config: &DynamicValue,
        terraform_version: &str,
    ) -> Result<(), ProviderError> {
        self.inner.configure(config, terraform_version).await
    }

    async fn plan_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        proposed_new_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<PlannedChange, ProviderError> {
        self.inner
            .plan_resource_change(type_name, prior_state, proposed_new_state, config)
            .await
    }

    async fn apply_resource_change(
        &mut self,
        type_name: &str,
        prior_state: &DynamicValue,
        planned_state: &DynamicValue,
        config: &DynamicValue,
    ) -> Result<DynamicValue, ProviderError> {
        if self.signal.is_raised() {
            return Err(ProviderError::NotSent(type_name.to_string()));
        }
        let stopper = self.inner.stopper();
        let call = self
            .inner
            .apply_resource_change(type_name, prior_state, planned_state, config);
        tokio::pin!(call);
        tokio::select! {
            biased;
            done = &mut call => return done,
            () = self.signal.raised() => {}
        }
        if let Some(stopper) = stopper {
            let asked = tokio::time::timeout(self.reply, stopper.stop());
            tokio::pin!(asked);
            tokio::select! {
                biased;
                done = &mut call => return done,
                reply = &mut asked => match reply {
                    Ok(Ok(())) => tracing::info!(type_name, "magma: asked the provider to stop"),
                    Ok(Err(e)) => tracing::warn!(type_name, error = %e, "magma: the provider refused to stop"),
                    Err(_) => tracing::warn!(type_name, "magma: the provider did not answer the stop"),
                },
            }
        }
        call.await
    }

    async fn read_resource(
        &mut self,
        type_name: &str,
        current_state: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        self.inner.read_resource(type_name, current_state).await
    }

    async fn read_data_source(
        &mut self,
        type_name: &str,
        config: &DynamicValue,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        self.inner.read_data_source(type_name, config).await
    }

    async fn import_resource_state(
        &mut self,
        type_name: &str,
        id: &str,
    ) -> Result<Option<DynamicValue>, ProviderError> {
        self.inner.import_resource_state(type_name, id).await
    }

    async fn upgrade_resource_state(
        &mut self,
        type_name: &str,
        stored_version: i64,
        raw_json: &[u8],
    ) -> Result<DynamicValue, ProviderError> {
        self.inner
            .upgrade_resource_state(type_name, stored_version, raw_json)
            .await
    }
}
