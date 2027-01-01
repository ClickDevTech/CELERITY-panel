// Behaviour shared by the sign-in, first-run setup and wizard forms.
(() => {
    document.querySelectorAll('.password-toggle').forEach((toggle) => {
        const input = document.getElementById(toggle.getAttribute('aria-controls'));
        toggle.addEventListener('click', () => {
            const reveal = input.type === 'password';
            input.type = reveal ? 'text' : 'password';
            toggle.setAttribute('aria-pressed', String(reveal));
            input.focus();
        });
    });

    document.querySelectorAll('.password-field + .caps-hint').forEach((hint) => {
        const input = hint.previousElementSibling.querySelector('input');
        const check = (event) => {
            if (event.getModifierState) hint.hidden = !event.getModifierState('CapsLock');
        };
        input.addEventListener('keydown', check);
        input.addEventListener('keyup', check);
        input.addEventListener('blur', () => { hint.hidden = true; });
    });

    // Guards against a double submit: a second login attempt or install run.
    const forms = document.querySelectorAll('form[data-busy-submit]');
    const setBusy = (form, busy) => {
        const submit = form.querySelector('[type="submit"]');
        submit.disabled = busy;
        submit.classList.toggle('is-busy', busy);
    };
    forms.forEach((form) => {
        form.addEventListener('submit', (event) => {
            // Deferred so that page validation can still cancel the submit.
            setTimeout(() => {
                if (!event.defaultPrevented) setBusy(form, true);
            });
        });
    });
    window.addEventListener('pageshow', (event) => {
        if (event.persisted) forms.forEach((form) => setBusy(form, false));
    });
})();
