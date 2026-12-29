//! A file in the origin's private file system, read and written through
//! its synchronous access handle, which a worker has: the storage of the
//! Cassis node's database. The browser lets one handle at a time hold a
//! file, so a second tab finds it taken.

use std::io;

use cassis_plugin::StorageBackend;
use js_sys::Reflect;
use send_wrapper::SendWrapper;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetFileOptions,
    FileSystemReadWriteOptions, FileSystemSyncAccessHandle, WorkerGlobalScope,
};

pub struct OpfsFile {
    handle: SendWrapper<FileSystemSyncAccessHandle>,
}

impl std::fmt::Debug for OpfsFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpfsFile")
    }
}

fn io_error(error: JsValue) -> io::Error {
    let message = Reflect::get(&error, &"message".into())
        .ok()
        .and_then(|message| message.as_string())
        .unwrap_or_else(|| format!("{error:?}"));
    io::Error::other(message)
}

async fn root() -> Result<FileSystemDirectoryHandle, io::Error> {
    let scope: WorkerGlobalScope = js_sys::global().unchecked_into();
    let root = JsFuture::from(scope.navigator().storage().get_directory())
        .await
        .map_err(io_error)?;
    Ok(root.unchecked_into())
}

impl OpfsFile {
    /// The file `name` at the root of the private file system, made if
    /// there is none.
    pub async fn open(name: &str) -> Result<Self, io::Error> {
        let options = FileSystemGetFileOptions::new();
        options.set_create(true);
        let file: FileSystemFileHandle =
            JsFuture::from(root().await?.get_file_handle_with_options(name, &options))
                .await
                .map_err(io_error)?
                .unchecked_into();
        let handle = JsFuture::from(file.create_sync_access_handle())
            .await
            .map_err(io_error)?;
        Ok(Self {
            handle: SendWrapper::new(handle.unchecked_into()),
        })
    }
}

fn at(offset: u64) -> FileSystemReadWriteOptions {
    let options = FileSystemReadWriteOptions::new();
    options.set_at(offset as f64);
    options
}

impl StorageBackend for OpfsFile {
    fn len(&self) -> Result<u64, io::Error> {
        Ok(self.handle.get_size().map_err(io_error)? as u64)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), io::Error> {
        let read = self
            .handle
            .read_with_u8_array_and_options(out, &at(offset))
            .map_err(io_error)?;
        if read as usize != out.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read past the end of the file",
            ));
        }
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), io::Error> {
        self.handle.truncate_with_f64(len as f64).map_err(io_error)
    }

    fn sync_data(&self) -> Result<(), io::Error> {
        self.handle.flush().map_err(io_error)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), io::Error> {
        let written = self
            .handle
            .write_with_u8_array_and_options(data, &at(offset))
            .map_err(io_error)?;
        if written as usize != data.len() {
            return Err(io::Error::other("the file took part of a write"));
        }
        Ok(())
    }

    fn close(&self) -> Result<(), io::Error> {
        self.handle.close();
        Ok(())
    }
}
