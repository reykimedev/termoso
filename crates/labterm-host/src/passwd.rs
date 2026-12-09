//! Unix user facts from `/etc/passwd`, `/etc/group` and `/etc/login.defs`.
//! Local files only (no NSS): Labterm logins are local users made by the
//! setup snippet.

/// The group whose members may be someone's own or admin login.
pub const PERSONAL_GROUP: &str = "labterm-users";

/// The group of AI agent users. Its members only ever get the agent shell.
pub const AGENT_GROUP: &str = "labterm-agent";

/// One `/etc/passwd` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passwd {
    /// Login name.
    pub name: String,
    /// UID.
    pub uid: u32,
    /// Primary GID.
    pub gid: u32,
    /// Home folder.
    pub home: String,
}

/// Find a user by name.
pub fn by_name(passwd: &str, name: &str) -> Option<Passwd> {
    find(passwd, |p| p.name == name)
}

/// Find a user by UID.
pub fn by_uid(passwd: &str, uid: u32) -> Option<Passwd> {
    find(passwd, |p| p.uid == uid)
}

fn find(passwd: &str, pred: impl Fn(&Passwd) -> bool) -> Option<Passwd> {
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 {
            return None;
        }
        let p = Passwd {
            name: f[0].to_owned(),
            uid: f[2].parse().ok()?,
            gid: f[3].parse().ok()?,
            home: f[5].to_owned(),
        };
        pred(&p).then_some(p)
    })
}

/// `UID_MIN` from `/etc/login.defs`, 1000 if unset.
pub fn uid_min(login_defs: &str) -> u32 {
    login_defs
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            (it.next()? == "UID_MIN").then(|| it.next()?.parse().ok())?
        })
        .next_back()
        .unwrap_or(1000)
}

/// Whether `user` is in `group`, as a supplementary or primary member.
pub fn in_group(group_file: &str, group: &str, user: &Passwd) -> bool {
    group_file.lines().any(|l| {
        let f: Vec<&str> = l.split(':').collect();
        f.len() >= 4
            && f[0] == group
            && (f[2].parse::<u32>().ok() == Some(user.gid)
                || f[3].split(',').any(|m| m == user.name))
    })
}

/// Whether `name` may be a member's own or admin login on this host: a
/// regular user (UID at least `UID_MIN`) in `labterm-users`.
pub fn personal_ok(passwd: &str, group_file: &str, login_defs: &str, name: &str) -> bool {
    by_name(passwd, name)
        .is_some_and(|p| p.uid >= uid_min(login_defs) && in_group(group_file, PERSONAL_GROUP, &p))
}

/// Whether `name` is a local user in [`AGENT_GROUP`].
pub fn agent_group(passwd: &str, group_file: &str, name: &str) -> bool {
    by_name(passwd, name).is_some_and(|p| in_group(group_file, AGENT_GROUP, &p))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        mke:x:1000:1000::/home/mke:/bin/bash\n\
        agent:x:998:998::/home/agent:/bin/sh\n";
    const GROUP: &str = "root:x:0:\nlabterm-users:x:1500:mke,agent\n";

    #[test]
    fn looks_up_users_and_groups() {
        assert_eq!(by_uid(PASSWD, 998).unwrap().name, "agent");
        assert_eq!(by_name(PASSWD, "mke").unwrap().home, "/home/mke");
        assert!(by_name(PASSWD, "nobody").is_none());
        assert_eq!(uid_min("# c\nUID_MIN 2000\n"), 2000);
        assert_eq!(uid_min(""), 1000);
        assert!(personal_ok(PASSWD, GROUP, "", "mke"));
        assert!(
            !personal_ok(PASSWD, GROUP, "", "agent"),
            "system UID below UID_MIN"
        );
        assert!(!personal_ok(PASSWD, GROUP, "", "root"));
        let groups = "labterm-agent:x:990:agent\n";
        assert!(agent_group(PASSWD, groups, "agent"));
        assert!(!agent_group(PASSWD, groups, "mke"));
    }
}
