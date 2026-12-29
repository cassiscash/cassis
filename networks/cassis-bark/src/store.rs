//! bark's state in a redb file.

use async_trait::async_trait;
use bark::persist::BarkPersister;
use bark::persist::adaptor::{
    Query, QueryRange, Record, SortKey, StorageAdaptor, StorageAdaptorWrapper,
};
use redb::{Database, ReadableDatabase, TableDefinition};
use std::path::Path;
use std::sync::Arc;

type Key = (u8, &'static [u8]);
type Value = (Option<&'static [u8]>, &'static [u8]);

/// (partition, primary key) -> (sort key, data)
const RECORDS: TableDefinition<Key, Value> = TableDefinition::new("records");

struct RedbStorage(Database);

pub fn open(path: &Path) -> anyhow::Result<Arc<dyn BarkPersister>> {
    let db = Database::create(path)?;
    let write = db.begin_write()?;
    write.open_table(RECORDS)?;
    write.commit()?;
    Ok(Arc::new(StorageAdaptorWrapper::new(RedbStorage(db))))
}

fn record(partition: u8, pk: &[u8], (sort_key, data): (Option<&[u8]>, &[u8])) -> Record {
    Record {
        partition,
        pk: pk.to_vec(),
        sort_key: sort_key.map(|key| SortKey::from_bytes(key.to_vec())),
        data: data.to_vec(),
    }
}

impl RedbStorage {
    /// The records of `partition` whose sort key is `wanted`, by primary key.
    fn scan(
        &self,
        partition: u8,
        wanted: impl Fn(Option<&[u8]>) -> bool,
    ) -> anyhow::Result<Vec<Record>> {
        let table = self.0.begin_read()?.open_table(RECORDS)?;
        let mut records = Vec::new();
        for entry in table.range((partition, &[][..])..)? {
            let (key, value) = entry?;
            let (found, pk) = key.value();
            if found != partition {
                break;
            }
            if wanted(value.value().0) {
                records.push(record(partition, pk, value.value()));
            }
        }
        Ok(records)
    }
}

#[async_trait]
impl StorageAdaptor for RedbStorage {
    async fn put(&mut self, record: Record) -> anyhow::Result<()> {
        let write = self.0.begin_write()?;
        write.open_table(RECORDS)?.insert(
            (record.partition, &record.pk[..]),
            (
                record.sort_key.as_ref().map(SortKey::as_bytes),
                &record.data[..],
            ),
        )?;
        write.commit()?;
        Ok(())
    }

    async fn get(&self, partition: u8, pk: &[u8]) -> anyhow::Result<Option<Record>> {
        let table = self.0.begin_read()?.open_table(RECORDS)?;
        let found = table.get((partition, pk))?;
        Ok(found.map(|value| record(partition, pk, value.value())))
    }

    async fn delete(&mut self, partition: u8, pk: &[u8]) -> anyhow::Result<Option<Record>> {
        let write = self.0.begin_write()?;
        let deleted = write
            .open_table(RECORDS)?
            .remove((partition, pk))?
            .map(|value| record(partition, pk, value.value()));
        write.commit()?;
        Ok(deleted)
    }

    async fn query_sorted<R: QueryRange>(&self, query: Query<R>) -> anyhow::Result<Vec<Record>> {
        let mut records = self.scan(query.partition, |key| {
            key.is_some_and(|key| query.range.contains(&SortKey::from_bytes(key.to_vec())))
        })?;
        records.sort_by(|a, b| a.sort_key.cmp(&b.sort_key));
        records.truncate(query.limit.unwrap_or(usize::MAX));
        Ok(records)
    }

    async fn get_all(&self, partition: u8) -> anyhow::Result<Vec<Record>> {
        self.scan(partition, |_| true)
    }
}
