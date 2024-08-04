use std::fmt::{Debug, Display, Formatter};

/// Wrapper implementing [`Debug`] and [`Display`] (only) if T implements the
/// Config/Context aware traits.
pub struct WithCtx<C, T> {
    config: C,
    value: T,
}

impl<C, T> Debug for WithCtx<C, T>
where
    C: Copy,
    T: CDebug<C>,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.value.cfmt(self.config, f)
    }
}

impl<T: ?Sized + CDebug<C>, C> CDebug<C> for &T {
    fn cfmt(&self, c: C, f: &mut Formatter<'_>) -> std::fmt::Result {
        CDebug::cfmt(&**self, c, f)
    }
}
impl<T: ?Sized + CDebug<C>, C> CDebug<C> for &mut T {
    fn cfmt(&self, c: C, f: &mut Formatter<'_>) -> std::fmt::Result {
        CDebug::cfmt(&**self, c, f)
    }
}

impl<C, T> Display for WithCtx<C, T>
where
    C: Copy,
    T: CDisplay<C>,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.value.cfmt(self.config, f)
    }
}

impl<T: ?Sized + CDisplay<C>, C> CDisplay<C> for &T {
    fn cfmt(&self, c: C, f: &mut Formatter<'_>) -> std::fmt::Result {
        CDisplay::cfmt(&**self, c, f)
    }
}

impl<T: ?Sized + CDisplay<C>, C> CDisplay<C> for &mut T {
    fn cfmt(&self, c: C, f: &mut Formatter<'_>) -> std::fmt::Result {
        CDisplay::cfmt(&**self, c, f)
    }
}

/// Convenience trait making it easier to attach Config/Context.
pub trait CWith<C> {
    fn with(&self, c: C) -> WithCtx<C, &Self>;
}

impl<C, T> CWith<C> for T {
    fn with(&self, c: C) -> WithCtx<C, &Self> {
        WithCtx {
            config: c,
            value: self,
        }
    }
}

/// [`Debug`] with Config/Context. This (hopefully) allows more
/// optimization options compared to using a thread-local static for this
/// Config/Context.
pub trait CDebug<C> {
    // We could have this a default impl for anything Debug, but that wouldn't
    // give a benefit (except for the potential to hide bugs), at least as long
    // as there is no specialization or negative trait bounds.
    fn cfmt(&self, c: C, f: &mut Formatter<'_>) -> std::fmt::Result;
}

/// [`Display`] with Config/Context.
pub trait CDisplay<C> {
    fn cfmt(&self, c: C, f: &mut Formatter<'_>) -> std::fmt::Result;
}
