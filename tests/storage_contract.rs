//! Menguji `argus::auth::testing` itu sendiri: storage yang benar harus lolos, dan storage yang
//! melanggar satu aturan harus ketahuan dengan pesan yang menyebut aturan tersebut.
#![cfg(feature = "testing")]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use argus::{
    auth::{testing, *},
    errors::error::ArgusErr,
};
use jiff::Timestamp;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Bug {
    Correct,
    CreateIsVerified,
    EmailCaseSensitive,
    SubjectCaseInsensitive,
    CreateWithIdentityLeavesUser,
    LinkKeepsPassword,
    LinkIgnoresEmail,
    LinkWipesOnFailure,
    LinkKeepsSessions,
    LinkInactive,
    ClaimInactive,
    ClaimTakesVerified,
    ClaimKeepsSessions,
    VerifyKeepsSessions,
    VerifyTwice,
    ResetKeepsSessions,
    ResetIgnoresExpected,
    ResetIgnoresEmail,
    ResetRace,
    ChangeKeepsSessions,
    ChangeVerifiesEmail,
    RehashRevokes,
    EmailKeepsSso,
    EmailKeepsSessions,
    EmailBlockedByUnverified,
    EmailTakesVerified,
    EmailTakesInactive,
    EmailReleasesOnFailure,
    EmailReleaseKeepsSessions,
    OffboardDropsIdentity,
    OffboardKeepsSessions,
    OffboardKeepsMfa,
    InactiveCanReset,
    ConsumeRace,
    ConsumeIgnoresFamily,
    NoTombstone,
    UnknownFamilyActive,
    ExpiredFamilyActive,
    FamilyActiveAnyOwner,
    FamilyExpiryMoves,
    StoreForeignFamily,
    StoreOverwritesToken,
    FindHidesUsed,
    RevokeAllHitsEveryone,
    MfaInsertOverwrites,
    MfaReplaceIgnoresExpected,
    MfaRemoveAnyOwner,
    LimiterRace,
    LimiterSlidingWindow,
    LimiterCountAdds,
}
use Bug::*;

struct Family {
    user_id: i64,
    expires_at: Timestamp,
    revoked: bool,
}

#[derive(Default)]
struct Db {
    users: Vec<AuthUser>,
    identities: Vec<(String, String, i64)>,
    families: HashMap<String, Family>,
    tokens: HashMap<String, StoredToken>,
    mfa: Vec<MfaRecord>,
    hits: HashMap<String, (Instant, u32)>,
}

impl Db {
    fn insert_user(&mut self, email: &str, name: &str, hash: &str, verified: bool) -> Result<AuthUser, ArgusErr> {
        if self.users.iter().any(|u| u.email.eq_ignore_ascii_case(email)) {
            return Err(ArgusErr::BADREQUEST);
        }
        let u = AuthUser {
            id: self.users.last().map_or(1, |u| u.id + 1),
            email: email.into(),
            fullname: name.into(),
            is_active: true,
            password_hash: hash.into(),
            email_verified: verified,
        };
        self.users.push(u.clone());
        Ok(u)
    }
    fn add_identity(&mut self, id: i64, iss: &str, sub: &str) -> Result<(), ArgusErr> {
        if self.identities.iter().any(|(i, s, u)| i == iss && (s == sub || *u == id)) {
            return Err(ArgusErr::BADREQUEST);
        }
        self.identities.push((iss.into(), sub.into(), id));
        Ok(())
    }
    fn revoke(&mut self, which: impl Fn(&str, i64) -> bool, tombstone: bool) {
        for (id, f) in self.families.iter_mut().filter(|(id, f)| which(id, f.user_id)) {
            f.revoked |= tombstone;
            self.tokens.values_mut().filter(|t| &t.family_id == id).for_each(|t| t.revoked = true);
        }
    }
    fn active(&mut self, id: i64) -> Option<&mut AuthUser> {
        self.users.iter_mut().find(|u| u.id == id && u.is_active)
    }
}

/// Storage di memori dengan satu lock (setara satu transaksi), dengan satu pelanggaran pilihan.
struct Memory {
    db: Mutex<Db>,
    bug: Bug,
}

impl Memory {
    fn is(&self, bug: Bug) -> bool {
        self.bug == bug
    }
    /// Ganti password bersyarat. `verify`/`keep` mengatur efek sampingnya.
    fn set_password(&self, id: i64, expected: Option<&str>, new: &str, verify: bool, keep: bool) -> bool {
        let mut db = self.db.lock().unwrap();
        let Some(u) = db.active(id).filter(|u| expected.is_none_or(|e| u.password_hash == e)) else { return false };
        u.password_hash = new.into();
        u.email_verified |= verify;
        if !keep {
            db.revoke(|_, u| u == id, true);
        }
        true
    }
}

#[async_trait::async_trait]
impl UserRepository for Memory {
    async fn find_by_id(&self, id: i64) -> Result<Option<AuthUser>, ArgusErr> {
        Ok(self.db.lock().unwrap().users.iter().find(|u| u.id == id).cloned())
    }
    async fn find_by_email(&self, email: &str) -> Result<Option<AuthUser>, ArgusErr> {
        let same = |u: &&AuthUser| if self.is(EmailCaseSensitive) { u.email == email } else { u.email.eq_ignore_ascii_case(email) };
        Ok(self.db.lock().unwrap().users.iter().find(same).cloned())
    }
    async fn create(&self, email: &str, name: &str, hash: &str) -> Result<AuthUser, ArgusErr> {
        self.db.lock().unwrap().insert_user(email, name, hash, self.is(CreateIsVerified))
    }
    async fn find_by_identity(&self, iss: &str, sub: &str) -> Result<Option<AuthUser>, ArgusErr> {
        let db = self.db.lock().unwrap();
        let loose = self.is(SubjectCaseInsensitive);
        let id = db.identities.iter().find(|(i, s, _)| i == iss && (s == sub || loose && s.eq_ignore_ascii_case(sub)));
        Ok(id.and_then(|(_, _, id)| db.users.iter().find(|u| u.id == *id).cloned()))
    }
    async fn create_with_identity(&self, email: &str, name: &str, iss: &str, sub: &str) -> Result<AuthUser, ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let u = db.insert_user(email, name, "", true)?;
        if let Err(e) = db.add_identity(u.id, iss, sub) {
            if !self.is(CreateWithIdentityLeavesUser) {
                db.users.pop();
            }
            return Err(e);
        }
        Ok(u)
    }
    async fn link_identity(&self, id: i64, email: &str, iss: &str, sub: &str) -> Result<(), ArgusErr> {
        let mut db = self.db.lock().unwrap();
        if self.is(LinkInactive) && db.active(id).is_none() {
            return db.add_identity(id, iss, sub);
        }
        if !self.is(LinkIgnoresEmail) && !db.active(id).is_some_and(|u| u.email == email) {
            return Err(ArgusErr::FORBIDDEN);
        }
        if self.is(LinkWipesOnFailure) {
            db.active(id).unwrap().password_hash.clear();
        }
        db.add_identity(id, iss, sub)?;
        if !self.is(LinkKeepsPassword) {
            db.active(id).unwrap().password_hash.clear();
        }
        if !self.is(LinkKeepsSessions) {
            db.revoke(|_, u| u == id, true);
        }
        Ok(())
    }
    async fn claim_unverified_with_identity(&self, id: i64, iss: &str, sub: &str) -> Result<(), ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let any = self.is(ClaimTakesVerified);
        if self.is(ClaimInactive) && db.active(id).is_none() && db.users.iter().any(|u| u.id == id) {
            return db.add_identity(id, iss, sub);
        }
        if !db.active(id).is_some_and(|u| any || !u.email_verified) {
            return Err(ArgusErr::FORBIDDEN);
        }
        db.add_identity(id, iss, sub)?;
        let u = db.active(id).unwrap();
        u.password_hash.clear();
        u.email_verified = true;
        if !self.is(ClaimKeepsSessions) {
            db.revoke(|_, u| u == id, true);
        }
        Ok(())
    }
    async fn verify_email_with_password(&self, id: i64, hash: &str) -> Result<bool, ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let again = self.is(VerifyTwice);
        let Some(u) = db.active(id).filter(|u| again || !u.email_verified) else { return Ok(false) };
        u.password_hash = hash.into();
        u.email_verified = true;
        if !self.is(VerifyKeepsSessions) {
            db.revoke(|_, u| u == id, true);
        }
        Ok(true)
    }
    async fn reset_password(&self, id: i64, email: &str, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        if !self.is(ResetIgnoresEmail) && !self.db.lock().unwrap().users.iter().any(|u| u.id == id && u.email == email) {
            return Ok(false);
        }
        if self.is(InactiveCanReset) {
            self.db.lock().unwrap().users.iter_mut().filter(|u| u.id == id).for_each(|u| u.is_active = true);
        }
        if self.is(ResetRace) {
            // SELECT lalu UPDATE tanpa syarat
            let current = self.find_by_id(id).await?;
            tokio::task::yield_now().await;
            let matches = current.is_some_and(|u| u.password_hash == expected);
            return Ok(matches && self.set_password(id, None, new, true, false));
        }
        let expected = (!self.is(ResetIgnoresExpected)).then_some(expected);
        Ok(self.set_password(id, expected, new, true, self.is(ResetKeepsSessions)))
    }
    async fn change_password(&self, id: i64, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        Ok(self.set_password(id, Some(expected), new, self.is(ChangeVerifiesEmail), self.is(ChangeKeepsSessions)))
    }
    async fn replace_password_hash(&self, id: i64, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        Ok(self.set_password(id, Some(expected), new, false, !self.is(RehashRevokes)))
    }
    async fn change_email(&self, id: i64, email: &str, hash: &str, new: &str) -> Result<bool, ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let holder = db.users.iter().find(|u| u.id != id && u.email.eq_ignore_ascii_case(new)).cloned();
        let released = holder.as_ref().filter(|h| !h.email_verified && (h.is_active || self.is(EmailTakesInactive)) && !self.is(EmailBlockedByUnverified)).map(|h| h.id);
        if holder.is_some() && released.is_none() && !(self.is(EmailTakesVerified) && holder.as_ref().is_some_and(|h| h.email_verified)) {
            return Err(ArgusErr::BADREQUEST);
        }
        let released = holder.map(|h| h.id);
        let release = |db: &mut Db| {
            if let Some(r) = released {
                db.users.retain(|u| u.id != r);
                if !self.is(EmailReleaseKeepsSessions) {
                    db.revoke(|_, u| u == r, true);
                }
            }
        };
        if self.is(EmailReleasesOnFailure) {
            release(&mut db);
        }
        if db.active(id).filter(|u| u.email == email && u.password_hash == hash).is_none() {
            return Ok(false);
        }
        release(&mut db);
        let u = db.active(id).unwrap();
        u.email = new.into();
        u.email_verified = true;
        if !self.is(EmailKeepsSso) {
            db.identities.retain(|(_, _, u)| *u != id);
        }
        if !self.is(EmailKeepsSessions) {
            db.revoke(|_, u| u == id, true);
        }
        Ok(true)
    }
    async fn offboard(&self, id: i64) -> Result<bool, ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let Some(u) = db.users.iter_mut().find(|u| u.id == id) else { return Ok(false) };
        u.is_active = false;
        u.password_hash.clear();
        if self.is(OffboardDropsIdentity) {
            db.identities.retain(|(_, _, u)| *u != id);
        }
        if !self.is(OffboardKeepsMfa) {
            db.mfa.retain(|r| r.user_id != id);
        }
        if !self.is(OffboardKeepsSessions) {
            db.revoke(|_, u| u == id, true);
        }
        Ok(true)
    }
}

#[async_trait::async_trait]
impl TokenStore for Memory {
    async fn store(&self, user_id: i64, family: &str, family_expires_at: Timestamp, token: &str, expires_at: Timestamp) -> Result<(), ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let foreign = db.families.get(family).is_some_and(|f| f.user_id != user_id);
        if (foreign && !self.is(StoreForeignFamily)) || (db.tokens.contains_key(token) && !self.is(StoreOverwritesToken)) {
            return Err(ArgusErr::BADREQUEST);
        }
        let f = db.families.entry(family.into()).or_insert(Family { user_id, expires_at: family_expires_at, revoked: false });
        if self.is(FamilyExpiryMoves) {
            f.expires_at = family_expires_at;
        }
        let stored = StoredToken { user_id, family_id: family.into(), family_expires_at, token: token.into(), expires_at, revoked: false };
        db.tokens.insert(token.into(), stored);
        Ok(())
    }
    async fn find(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> {
        let db = self.db.lock().unwrap();
        Ok(db.tokens.get(token).filter(|t| !(self.is(FindHidesUsed) && t.revoked)).map(|t| {
            let f = &db.families[&t.family_id];
            StoredToken { family_expires_at: f.expires_at, revoked: t.revoked || f.revoked, ..t.clone() }
        }))
    }
    async fn consume(&self, token: &str) -> Result<Option<StoredToken>, ArgusErr> {
        let Some(found) = self.find(token).await? else { return Ok(None) };
        if self.is(ConsumeRace) {
            tokio::task::yield_now().await;
        }
        let mut db = self.db.lock().unwrap();
        let family_ok = self.is(ConsumeIgnoresFamily) || !db.families[&found.family_id].revoked;
        let t = db.tokens.get_mut(token).unwrap();
        let unused = if self.is(ConsumeRace) { !found.revoked } else { !t.revoked };
        if !unused || !family_ok {
            return Ok(None);
        }
        t.revoked = true;
        Ok(Some(found))
    }
    async fn revoke_family(&self, family: &str) -> Result<(), ArgusErr> {
        self.db.lock().unwrap().revoke(|f, _| f == family, !self.is(NoTombstone));
        Ok(())
    }
    async fn revoke_all_for_user(&self, id: i64) -> Result<(), ArgusErr> {
        self.db.lock().unwrap().revoke(|_, u| u == id || self.is(RevokeAllHitsEveryone), true);
        Ok(())
    }
    async fn is_family_revoked(&self, family: &str) -> Result<bool, ArgusErr> {
        Ok(self.db.lock().unwrap().families.get(family).is_some_and(|f| f.revoked))
    }
    async fn is_family_active(&self, family: &str, user_id: i64) -> Result<bool, ArgusErr> {
        let db = self.db.lock().unwrap();
        let Some(f) = db.families.get(family) else { return Ok(self.is(UnknownFamilyActive)) };
        Ok(!f.revoked && (self.is(FamilyActiveAnyOwner) || f.user_id == user_id) && (self.is(ExpiredFamilyActive) || f.expires_at > Timestamp::now()))
    }
}

#[async_trait::async_trait]
impl MfaStore for Memory {
    async fn list(&self, user_id: i64) -> Result<Vec<MfaRecord>, ArgusErr> {
        Ok(self.db.lock().unwrap().mfa.iter().filter(|r| r.user_id == user_id).cloned().collect())
    }
    async fn insert(&self, record: MfaRecord) -> Result<(), ArgusErr> {
        let mut db = self.db.lock().unwrap();
        if self.is(MfaInsertOverwrites) {
            db.mfa.retain(|r| r.id != record.id);
        }
        if db.mfa.iter().any(|r| r.id == record.id) {
            return Err(ArgusErr::BADREQUEST);
        }
        db.mfa.push(record);
        Ok(())
    }
    async fn replace_data(&self, id: &str, expected: &str, new: &str) -> Result<bool, ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let any = self.is(MfaReplaceIgnoresExpected);
        let Some(r) = db.mfa.iter_mut().find(|r| r.id == id && (any || r.data == expected)) else { return Ok(false) };
        r.data = new.into();
        Ok(true)
    }
    async fn remove(&self, user_id: i64, id: &str) -> Result<bool, ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let (before, any) = (db.mfa.len(), self.is(MfaRemoveAnyOwner));
        db.mfa.retain(|r| !(r.id == id && (any || r.user_id == user_id)));
        Ok(db.mfa.len() < before)
    }
    async fn remove_all(&self, user_id: i64) -> Result<(), ArgusErr> {
        self.db.lock().unwrap().mfa.retain(|r| r.user_id != user_id);
        Ok(())
    }
}

#[async_trait::async_trait]
impl RateLimiter for Memory {
    async fn hit(&self, key: &str, window: Duration) -> Result<u32, ArgusErr> {
        if self.is(LimiterRace) {
            let n = self.count(key).await? + 1;
            tokio::task::yield_now().await;
            let mut db = self.db.lock().unwrap();
            let now = Instant::now();
            let ends = db.hits.get(key).map(|e| e.0).filter(|e| *e > now).unwrap_or(now + window);
            db.hits.insert(key.into(), (ends, n));
            return Ok(n);
        }
        let mut db = self.db.lock().unwrap();
        let now = Instant::now();
        let e = db.hits.entry(key.into()).or_insert((now + window, 0));
        if e.0 <= now {
            *e = (now + window, 0);
        }
        if self.is(LimiterSlidingWindow) {
            e.0 = now + window;
        }
        e.1 += 1;
        Ok(e.1)
    }
    async fn count(&self, key: &str) -> Result<u32, ArgusErr> {
        let mut db = self.db.lock().unwrap();
        let Some(e) = db.hits.get_mut(key).filter(|e| e.0 > Instant::now()) else { return Ok(0) };
        e.1 += self.is(LimiterCountAdds) as u32;
        Ok(e.1)
    }
    async fn clear(&self, key: &str) -> Result<(), ArgusErr> {
        self.db.lock().unwrap().hits.remove(key);
        Ok(())
    }
}

/// Jalankan seluruh kontrak; `Err` berisi pesan pelanggaran pertama.
async fn run(bug: Bug) -> Result<(), String> {
    let m = Arc::new(Memory { db: Mutex::default(), bug });
    tokio::spawn(async move {
        testing::user_repository(m.clone(), m.clone()).await;
        testing::token_store(m.clone(), m.clone()).await;
        testing::mfa_store(m.clone(), m.clone()).await;
        testing::offboard_removes_mfa(m.clone(), m.clone()).await;
        testing::rate_limiter(m).await;
    })
    .await
    .map_err(|e| match e.into_panic().downcast::<String>() {
        Ok(s) => *s,
        Err(p) => p.downcast::<&str>().map_or_else(|_| "?".into(), |s| s.to_string()),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn correct_storage_passes() {
    assert_eq!(run(Correct).await, Ok(()));
}

#[tokio::test(flavor = "multi_thread")]
async fn memory_rate_limiter_passes() {
    testing::rate_limiter(Arc::new(MemoryRateLimiter::default())).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_violation_is_caught() {
    let cases = [
        (CreateIsVerified, "create: email_verified harus false"),
        (EmailCaseSensitive, "find_by_email dengan huruf besar"),
        (SubjectCaseInsensitive, "subject harus dicocokkan persis"),
        (CreateWithIdentityLeavesUser, "create_with_identity yang gagal"),
        (LinkKeepsPassword, "link_identity harus mengosongkan password_hash"),
        (LinkIgnoresEmail, "link_identity: expected_email yang tidak cocok"),
        (LinkWipesOnFailure, "link_identity yang gagal"),
        (LinkKeepsSessions, "link_identity harus mencabut"),
        (LinkInactive, "link_identity: akun nonaktif harus error"),
        (ClaimInactive, "claim_unverified_with_identity: akun nonaktif harus error"),
        (ClaimTakesVerified, "yang sudah terverifikasi harus error (takeover)"),
        (ClaimKeepsSessions, "claim_unverified_with_identity harus mencabut"),
        (VerifyKeepsSessions, "verify_email_with_password harus mencabut"),
        (VerifyTwice, "verify_email_with_password pada akun terverifikasi"),
        (ResetKeepsSessions, "reset_password harus mencabut"),
        (ResetIgnoresExpected, "reset_password: expected_hash yang tidak cocok"),
        (ResetIgnoresEmail, "reset_password: expected_email yang tidak cocok"),
        (ResetRace, "reset_password dengan expected_hash yang sama"),
        (ChangeKeepsSessions, "change_password harus mencabut"),
        (ChangeVerifiesEmail, "change_password tidak boleh mengubah email_verified"),
        (RehashRevokes, "replace_password_hash tidak boleh mencabut sesi"),
        (EmailKeepsSso, "change_email harus melepas SEMUA identitas SSO"),
        (EmailKeepsSessions, "change_email harus mencabut"),
        (EmailBlockedByUnverified, "belum terverifikasi harus bisa diambil"),
        (EmailTakesVerified, "email milik akun lain harus error"),
        (EmailTakesInactive, "alamat milik akun nonaktif harus error"),
        (EmailReleasesOnFailure, "yang batal tidak boleh menghapus pemegang"),
        (EmailReleaseKeepsSessions, "harus mencabut sesi akun yang alamatnya"),
        (OffboardDropsIdentity, "find_by_identity setelah offboard"),
        (OffboardKeepsSessions, "offboard harus mencabut"),
        (OffboardKeepsMfa, "offboard harus menghapus semua faktor MFA"),
        (InactiveCanReset, "reset_password: akun nonaktif harus ditolak"),
        (ConsumeRace, "consume (refresh token sekali pakai)"),
        (ConsumeIgnoresFamily, "token yang disimpan setelah family dicabut"),
        (NoTombstone, "revoke_family: is_family_active masih true"),
        (UnknownFamilyActive, "family tidak dikenal harus false (gagal tertutup)"),
        (ExpiredFamilyActive, "family yang kedaluwarsa harus false"),
        (FamilyActiveAnyOwner, "family milik user lain harus false"),
        (FamilyExpiryMoves, "tidak boleh bergeser saat rotasi"),
        (StoreForeignFamily, "store ke family milik user lain"),
        (StoreOverwritesToken, "store dengan token yang sudah ada"),
        (FindHidesUsed, "mengembalikan None"),
        (RevokeAllHitsEveryone, "revoke_all_for_user tidak boleh mengenai user lain"),
        (MfaInsertOverwrites, "insert: id yang sudah ada harus error"),
        (MfaReplaceIgnoresExpected, "replace_data: expected yang tidak cocok"),
        (MfaRemoveAnyOwner, "remove: faktor milik user lain"),
        (LimiterRace, "hit harus atomik"),
        (LimiterSlidingWindow, "tidak boleh memperpanjangnya"),
        (LimiterCountAdds, "count tidak boleh menambah hitungan"),
    ];
    let runs: Vec<_> = cases.map(|(bug, want)| (bug, want, tokio::spawn(run(bug)))).into_iter().collect();
    let mut missed = Vec::new();
    for (bug, want, run) in runs {
        match run.await.unwrap() {
            Err(msg) if msg.contains(want) => {}
            other => missed.push(format!("{bug:?}: ingin {want:?}, dapat {other:?}")),
        }
    }
    assert!(missed.is_empty(), "{}", missed.join("\n"));
}
