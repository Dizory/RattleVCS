// SPDX-License-Identifier: MIT
//! Compare every typed catalogue byte to the exact compiled old Forge schema.
//! The release generator first proves these pinned fields reconstruct the
//! original exact catalogue SHA-256 byte stream. No schema-only path cache.
use super::{Db, Instant, Statement, SQLITE_ROW, SQLITE_DONE,
            sqlite3_column_blob, sqlite3_column_bytes, sqlite3_column_type, sqlite3_step};
mod catalogue_expected;
pub(super) const ROWS:&[u8] = b"SELECT CAST(type AS BLOB),CAST(name AS BLOB),CAST(tbl_name AS BLOB),CAST(sql AS BLOB) FROM main.sqlite_schema ORDER BY type,name\0";
const BLOB:i32=4;
const NULL:i32=5;

fn field(stmt:Statement,col:i32,data:&mut &[u8])->Option<()> {
    let (header,rest)=data.split_at_checked(4)?;
    let expectation=u32::from_be_bytes(header.try_into().ok()?);
    let actual=unsafe{sqlite3_column_type(stmt,col)};
    if expectation==u32::MAX{
        if col!=3||actual!=NULL{return None}
        *data=rest;
        return Some(())
    }
    if actual!=BLOB{return None}
    let (field,rest)=rest.split_at_checked(usize::try_from(expectation).ok()?)?;
    let p=unsafe{sqlite3_column_blob(stmt,col)};
    let n=usize::try_from(unsafe{sqlite3_column_bytes(stmt,col)}).ok()?;
    if n!=field.len(){return None}
    if n>0 && (p.is_null() || unsafe{std::slice::from_raw_parts(p,n)}!=field){return None}
    *data=rest;
    Some(())
}

pub(super) fn verify(db:&Db)->Option<()> {
    let s=db.prepare(ROWS,true)?;
    let mut exact=catalogue_expected::TABLE;
    for _ in 0..catalogue_expected::ROW_COUNT {
        if Instant::now()>=*db.1||unsafe{sqlite3_step(s.0)}!=SQLITE_ROW{return None}
        for col in 0..4 {field(s.0,col,&mut exact)?;}
    }
    if !exact.is_empty()||unsafe{sqlite3_step(s.0)}!=SQLITE_DONE{return None}
    s.finish()?;
    if Instant::now()>=*db.1{return None}
    Some(())
}
