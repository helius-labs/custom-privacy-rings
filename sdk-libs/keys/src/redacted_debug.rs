pub const REDACTED: &str = "<redacted>";

/// `Debug` of a struct whose every field is listed, a field left out fails to compile.
#[macro_export]
macro_rules! redacted_debug {
    ($name:ident $(<$($lifetime:lifetime),+>)? {
        $(shown: [$($shown:ident),* $(,)?] $(,)?)?
        $(present: [$($present:ident),* $(,)?] $(,)?)?
        $(hidden: [$($hidden:ident),* $(,)?] $(,)?)?
    }) => {
        impl ::core::fmt::Debug for $name $(<$($lifetime),+>)? {
            fn fmt(&self, formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                let Self {
                    $($($shown,)*)?
                    $($($present,)*)?
                    $($($hidden: _,)*)?
                } = self;
                formatter
                    .debug_struct(::core::stringify!($name))
                    $($(.field(::core::stringify!($shown), $shown))*)?
                    $($(.field(
                        ::core::stringify!($present),
                        &$present.as_ref().map(|_| $crate::REDACTED),
                    ))*)?
                    $($(.field(::core::stringify!($hidden), &$crate::REDACTED))*)?
                    .finish()
            }
        }
    };
}

#[cfg(test)]
mod tests {
    struct Encrypted<'a> {
        ring: &'a str,
        list_salt: Option<[u8; 32]>,
        backup_salt: Option<[u8; 32]>,
        blinding: [u8; 32],
    }

    redacted_debug!(Encrypted<'_> {
        shown: [ring],
        present: [list_salt, backup_salt],
        hidden: [blinding],
    });

    #[test]
    fn prints_shown_fields_and_marks_the_rest() {
        let encrypted = Encrypted {
            ring: "ring",
            list_salt: Some([7; 32]),
            backup_salt: None,
            blinding: [9; 32],
        };
        let printed = format!("{encrypted:?}");
        assert!(!printed.contains(&format!("{:?}", encrypted.blinding)));
        assert_eq!(
            printed,
            r#"Encrypted { ring: "ring", list_salt: Some("<redacted>"), backup_salt: None, blinding: "<redacted>" }"#
        );
    }
}
