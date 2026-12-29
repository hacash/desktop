use std::{
    borrow::Cow,
    io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) enum Locale {
    #[default]
    #[serde(rename = "zh-CN")]
    Chinese,
    #[serde(rename = "en-US")]
    English,
}

impl Locale {
    pub(crate) fn tag(self) -> &'static str {
        self.choose("zh-CN", "en-US")
    }

    pub(crate) fn explorer_tag(self) -> &'static str {
        self.choose("zh_CN", "en_US")
    }

    pub(crate) fn desktop_title(self) -> &'static str {
        self.choose("Hacash 桌面", "Hacash Desktop")
    }

    pub(crate) fn offline_title(self) -> &'static str {
        self.choose("Hacash 桌面 · 离线钱包", "Hacash Desktop · Offline Wallet")
    }

    pub(crate) fn explorer_title(self) -> &'static str {
        self.choose("Hacash 区块浏览器", "Hacash Explorer")
    }

    pub(crate) fn choose<T>(self, chinese: T, english: T) -> T {
        match self {
            Self::Chinese => chinese,
            Self::English => english,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Message {
    chinese: Cow<'static, str>,
    english: Cow<'static, str>,
}

impl Message {
    pub(crate) const fn new(chinese: &'static str, english: &'static str) -> Self {
        Self {
            chinese: Cow::Borrowed(chinese),
            english: Cow::Borrowed(english),
        }
    }

    pub(crate) fn detail(
        chinese: &'static str,
        english: &'static str,
        detail: impl std::fmt::Display,
    ) -> Self {
        Self {
            chinese: format!("{chinese}：{detail}").into(),
            english: format!("{english}: {detail}").into(),
        }
    }

    pub(crate) fn append(self, context: Self) -> Self {
        Self {
            chinese: format!("{} {}", self.chinese, context.chinese).into(),
            english: format!("{} {}", self.english, context.english).into(),
        }
    }

    pub(crate) fn caused_by(chinese: &'static str, english: &'static str, detail: Self) -> Self {
        Self {
            chinese: format!("{chinese}：{}", detail.chinese).into(),
            english: format!("{english}: {}", detail.english).into(),
        }
    }

    pub(crate) fn text(&self, locale: Locale) -> String {
        locale.choose(&self.chinese, &self.english).to_string()
    }
}

const FILE_NAME: &str = "locale.json";

pub(crate) fn load(root: &Path) -> Locale {
    use std::io::Read;
    let mut text = String::new();
    if std::fs::File::open(root.join(FILE_NAME))
        .and_then(|file| file.take(32).read_to_string(&mut text))
        .is_ok()
    {
        serde_json::from_str(&text).unwrap_or_default()
    } else {
        Locale::default()
    }
}

pub(crate) fn save(root: PathBuf, locale: Locale) -> io::Result<()> {
    let json = serde_json::to_vec(&locale)?;
    crate::preferences::write(&root, FILE_NAME, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_locale_round_trips_and_invalid_files_default_to_chinese() {
        let root = std::env::temp_dir().join(format!("hacash-test-locale-{}", std::process::id()));
        assert_eq!(load(&root), Locale::Chinese);
        save(root.clone(), Locale::English).unwrap();
        assert_eq!(load(&root), Locale::English);
        save(root.clone(), Locale::Chinese).unwrap();
        assert_eq!(load(&root), Locale::Chinese);
        std::fs::write(root.join(FILE_NAME), b"\"other\"").unwrap();
        assert_eq!(load(&root), Locale::Chinese);
        std::fs::remove_dir_all(root).unwrap();
    }
}
