// SPDX-License-Identifier: MIT
//! Draft custody adapter. Integrate only as a private sibling of the typed
//! journal under owner/custody, after an admitted publication guard can lend
//! the already-open same-mount roster journal directory. No path-based APIs.
use super::write_journal::{decode_records,record_name,Enrollment,FileId,Intent,Journal,Operation,Terminal};
use crate::files;
use std::{fs::File,io,os::unix::fs::MetadataExt};

const LIMIT:usize=512;
pub(super) struct JournalFd<'a> {
    dir:&'a File,
    mount:u64,
    journal:FileId,
}
impl<'a> JournalFd<'a> {
    // Constructor must be private to admitted custody; the caller must
    // prove the publication lock and registration before borrowing dir.
    pub(super) fn verified(dir:&'a File,mount:u64,enrollment:Enrollment)->io::Result<Self>{
        let out=Self{dir,mount,journal:enrollment.journal};
        out.check()?;
        Ok(out)
    }
    fn check(&self)->io::Result<()>{
        let m=files::owned(self.dir,true,self.mount)?;
        if (m.dev(),m.ino())!=(self.journal.dev,self.journal.ino){return Err(files::bad())}
        Ok(())
    }
    fn get(&self, name:&str)->io::Result<Option<Vec<u8>>>{
        self.check()?;
        let Some(fd)=files::optional(self.dir,name)? else{return Ok(None)};
        let before=files::owned(&fd,false,self.mount)?;
        if before.mode()&0o7777!=0o400||before.gid()!=self.dir.metadata()?.gid(){return Err(files::bad())}
        let (data,stamp)=files::content(&fd,LIMIT,self.mount)?;
        let (fresh,witness)=files::get(self.dir,name,LIMIT,self.mount)?;
        if files::Stamp::of(&before)!=stamp||stamp!=witness||data!=fresh{return Err(files::bad())}
        self.check()?;
        Ok(Some(data))
    }
    pub(super) fn load(&self,op:Operation)->io::Result<Journal>{
        let i=self.get(&record_name(op,false).ok_or_else(files::bad)?)?;
        let t=self.get(&record_name(op,true).ok_or_else(files::bad)?)?;
        Ok(decode_records(op,i.as_deref(),t.as_deref()))
    }
    pub(super) fn save_new_intent(&self,intent:Intent)->io::Result<()>{
        let op=intent.operation();
        if self.load(op)?!=Journal::Empty{return Err(files::bad())}
        files::write_once(self.dir,&record_name(op,false).ok_or_else(files::bad)?,self.mount,&intent.canonical())?;
        if self.load(op)?!=Journal::IntentOnly{return Err(files::bad())}
        Ok(())
    }
    pub(super) fn save_new_terminal(&self,intent:Intent,terminal:Terminal)->io::Result<()>{
        let op=intent.operation();
        let name=record_name(op,false).ok_or_else(files::bad)?;
        let i=self.get(&name)?.ok_or_else(files::bad)?;
        if i!=intent.canonical()||self.load(op)?!=Journal::IntentOnly{return Err(files::bad())}
        // Descriptor-relative EXCL and file+directory fsync; no overwrite.
        // Caller verifies the terminal against actual publication first.
        files::write_once(self.dir,&record_name(op,true).ok_or_else(files::bad)?,self.mount,&terminal.canonical())?;
        if self.load(op)?!=(Journal::Ended{intent,terminal}){return Err(files::bad())}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::write_journal::RefWitness;
    use std::os::unix::fs::DirBuilderExt;

    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) { let _=std::fs::remove_dir_all(&self.0); }
    }

    #[test] fn exact_fd_no_overwrite_and_reopen() {
        let path=std::env::temp_dir().join(format!("rv-journal-fd-test-{}",std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let scratch=Scratch(path);
        let dir=files::bare_dir(&scratch.0).unwrap();
        let md=dir.metadata().unwrap();
        let file=|ino| FileId{dev:md.dev(),ino};
        let stamp=|ino,oid|RefWitness{oid:[oid;20],id:file(ino),mtime_sec:2,mtime_nsec:5};
        let identity=Enrollment{grant:[1;32],initial_census:[2;32],repository:file(10),database:file(11),
            ref_parent:file(12),journal:file(md.ino())};
        let mount=files::mount(&dir).unwrap();
        assert!(JournalFd::verified(&dir,mount,Enrollment{journal:file(0),..identity}).is_err());
        let fd=JournalFd::verified(&dir,mount,identity).unwrap();
        let old=stamp(15,4);
        let new=stamp(16,5);
        let intent=Intent::new(identity,[1;16],[1;32],old,new,None).unwrap();
        let op=intent.operation();
        let terminal=Terminal::Published{intent_digest:[3;32],published:new,census_digest:[4;32]};
        assert!(fd.save_new_terminal(intent,terminal).is_err());
        assert_eq!(fd.load(op).unwrap(),Journal::Empty);
        fd.save_new_intent(intent).unwrap();
        assert!(fd.save_new_intent(intent).is_err());
        assert_eq!(fd.load(op).unwrap(),Journal::IntentOnly);
        fd.save_new_terminal(intent,terminal).unwrap();
        assert!(fd.save_new_terminal(intent,Terminal::Aborted{intent_digest:[3;32],unchanged:old,census_digest:[5;32]}).is_err());
        let again=JournalFd::verified(&dir,mount,identity).unwrap();
        assert_eq!(again.load(op).unwrap(),Journal::Ended{intent,terminal});
        assert_eq!(files::list(&dir,2).unwrap().len(),2);
    }
}
