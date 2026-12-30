use std::{
    borrow::Cow,
    io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) enum Locale {
    #[serde(rename = "zh-CN")]
    Chinese,
    #[default]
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
    fn missing_or_invalid_preference_defaults_to_english_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let locale = load(dir.path());
        assert_eq!(locale, Locale::English);
        assert_eq!(locale.explorer_tag(), "en_US");
        assert_eq!(locale.offline_title(), "Hacash Desktop · Offline Wallet");
        assert!(!path.exists());
        std::fs::write(&path, b"\"other\"").unwrap();
        assert_eq!(load(dir.path()), Locale::English);
        assert_eq!(std::fs::read(path).unwrap(), b"\"other\"");
    }

    #[test]
    fn existing_language_choices_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join(FILE_NAME), b"\"zh-CN\"").unwrap();
        assert_eq!(load(root), Locale::Chinese);
        assert_eq!(load(root).explorer_tag(), "zh_CN");
        for locale in [Locale::English, Locale::Chinese] {
            save(root.to_owned(), locale).unwrap();
            assert_eq!(load(root), locale);
        }
    }
}
