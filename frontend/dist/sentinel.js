    (() => {
      const byId = id => document.getElementById(id);
      const root = document.documentElement;
      const reduced = matchMedia('(prefers-reduced-motion: reduce)');
      const crest = byId('replay');
      const shield = crest.querySelector('.sentinel-shield');
      const content = byId('content');
      const heading = byId('heading');
      const login = byId('login');
      const recovery = byId('recovery');
      const email = byId('email');
      const password = byId('password');
      const remember = byId('remember');
      const notice = byId('notice');
      const account = byId('account');
      const signInButton = login.querySelector('button[type=submit]');
      const signOut = byId('sign-out');
      let submitting = false;
      const introAnimations = [];
      const introTimers = [];
      let manualIntro = false;
      let pulseTimer;
      const replayIntro = byId('intro-again');
      const mark = document.querySelector('.wordmark');
      const letters = Array.from(mark.textContent, (letter, index) => {
        const span = document.createElement('span');
        span.setAttribute('aria-hidden', 'true');
        span.style.setProperty('--order', index);
        span.textContent = letter;
        return span;
      });
      mark.replaceChildren(...letters);
      function clearPulse() {
        clearTimeout(pulseTimer);
        shield.classList.remove('replaying');
        root.classList.remove('responding');
      }
      function pulseShield() {
        if (reduced.matches || root.classList.contains('motion-paused') || root.classList.contains('responding')) return;
        root.classList.add('responding');
        shield.classList.add('replaying');
        pulseTimer = setTimeout(clearPulse, 970);
      }
      function syncMotionControls() {
        const paused = root.classList.contains('motion-paused');
        byId('pause-label').textContent = paused ? 'Resume motion' : 'Pause motion';
        byId('pause-icon').setAttribute('d', paused ? 'M6 4l9 6-9 6Z' : 'M7 4.5v11M13 4.5v11');
        crest.disabled = reduced.matches || paused || root.classList.contains('opening');
        replayIntro.disabled = paused;
        document.querySelector('.motion-tools').hidden = reduced.matches;
      }
      syncMotionControls();
      byId('pause').addEventListener('click', () => {
        clearPulse();
        const paused = root.classList.toggle('motion-paused');
        try { localStorage.setItem('sentinel.motion', paused ? 'paused' : 'playing'); } catch {}
        syncMotionControls();
      });

      function finishIntro(focusHeading = false) {
        if (!root.classList.contains('opening')) return;
        root.classList.remove('opening', 'positioned', 'unfold');
        clearTimeout(window.introWatchdog);
        introTimers.splice(0).forEach(clearTimeout);
        introAnimations.splice(0).forEach(animation => animation.cancel());
        shield.classList.remove('assembling');
        content.inert = false;
        syncMotionControls();
        try { sessionStorage.setItem('sentinel.intro.v2', 'seen'); } catch {}
        if (manualIntro && !reduced.matches) replayIntro.focus({preventScroll: true});
        else if (focusHeading || document.activeElement === byId('skip')) heading.focus({preventScroll: true});
        manualIntro = false;
      }
      window.finishSentinelIntro = finishIntro;
      byId('skip').addEventListener('click', () => finishIntro(true));
      window.addEventListener('resize', () => finishIntro());
      reduced.addEventListener('change', () => {
        if (reduced.matches) {
          finishIntro();
          clearPulse();
        }
        syncMotionControls();
      });

      function startIntro() {
        if (!root.classList.contains('opening')) return;
        const midX = document.documentElement.clientWidth / 2;
        const midY = window.innerHeight / 2;
        const compact = window.innerWidth < 440 || window.innerHeight < 530;
        const tagline = document.querySelector('.tagline');
        const positions = [
          {element: crest, y: midY - 52, scale: compact ? 2.26 : 3, reveal: 0},
          {element: mark, y: midY + (compact ? 75 : 111), scale: compact ? 1.62 : 2.05, reveal: .21},
          {element: tagline, y: midY + (compact ? 104 : 149), scale: compact ? 1.04 : 1.22, reveal: .42}
        ];
        // Measure the actual resting positions so the same elements land in the header at every width.
        for (const {element, y, scale, reveal} of positions) {
          const bounds = element.getBoundingClientRect();
          const start = 'translate(' + (midX - bounds.left - bounds.width / 2) + 'px,' +
            (y - bounds.top - bounds.height / 2) + 'px) scale(' + scale + ')';
          const frames = [{transform: start, opacity: reveal ? 0 : 1, offset: 0}];
          if (reveal) frames.push({transform: start, opacity: 0, offset: reveal},
            {transform: start, opacity: 1, offset: reveal + .12});
          frames.push({transform: start, opacity: 1, offset: .68, easing: 'cubic-bezier(.55,.02,.18,1)'},
            {transform: 'translate(0,0) scale(1)', opacity: 1, offset: 1});
          introAnimations.push(element.animate(frames, {duration: 3020, fill: 'both'}));
        }
        content.inert = true;
        crest.disabled = true;
        shield.classList.add('assembling');
        root.classList.add('positioned');
        introTimers.push(setTimeout(() => root.classList.add('unfold'), 2140));
        introTimers.push(setTimeout(() => finishIntro(), 3050));
      }

      crest.addEventListener('click', pulseShield);
      replayIntro.addEventListener('click', () => {
        if (reduced.matches || replayIntro.disabled || root.classList.contains('opening')) return;
        clearPulse();
        root.classList.add('opening');
        manualIntro = true;
        byId('skip').focus({preventScroll: true});
        try { startIntro(); } catch { finishIntro(true); }
      });
      byId('show').addEventListener('click', () => {
        const show = password.type === 'password';
        password.type = show ? 'text' : 'password';
        const label = show ? 'Hide password' : 'Show password';
        byId('show').setAttribute('aria-label', label);
        byId('show').title = label;
        byId('slash').toggleAttribute('hidden', !show);
      });
      // Clear the value stored by older, standalone previews on this origin.
      try { localStorage.removeItem('sentinel.preview.rememberedEmail'); } catch {}
      function show(section, title, moveFocus = true) {
        login.hidden = section !== login;
        recovery.hidden = section !== recovery;
        account.hidden = section !== account;
        notice.textContent = '';
        notice.classList.remove('error');
        heading.textContent = title;
        document.title = title + ' · Sentinel';
        section.classList.remove('swap-in');
        section.classList.add('swap-in');
        if (moveFocus) heading.focus({preventScroll: true});
      }
      function feedback(text) {
        notice.classList.add('error');
        notice.textContent = text;
      }
      async function request(path, payload) {
        const options = {credentials:'same-origin', cache:'no-store', headers:{Accept:'application/json'}};
        if (payload !== undefined) {
          const gate = await fetch('/api/auth/csrf', options);
          if (!gate.ok) throw new Error('Session check unavailable');
          const {csrfToken} = await gate.json();
          if (!csrfToken) throw new Error('No session check token');
          options.method = 'POST';
          Object.assign(options.headers, {'Content-Type':'application/json','X-CSRF-Token':csrfToken});
          options.body = JSON.stringify(payload);
        }
        return fetch(path, options);
      }
      function showAccount(user, moveFocus) {
        byId('account-name').textContent = user.username;
        email.value = '';
        password.value = '';
        if (password.type !== 'password') byId('show').click();
        show(account, 'You’re signed in', moveFocus);
      }
      login.addEventListener('submit', async event => {
        event.preventDefault();
        if (submitting) return;
        if (location.protocol === 'file:') {
          feedback('Start the SENTINEL server, then open http://127.0.0.1:8000.');
          return;
        }
        if (!email.value.trim()) { feedback('Enter your username or email.'); email.focus(); return; }
        submitting = true;
        signInButton.disabled = true;
        signInButton.textContent = 'Signing in…';
        byId('forgot').disabled = true;
        notice.textContent = '';
        try {
          const result = await request('/api/auth/login', {identifier:email.value.trim(), password:password.value, remember:remember.checked});
          if (result.status === 401) {
            feedback('Invalid username or password.');
            password.value = '';
            password.focus();
          } else if (result.status === 429) {
            const seconds = Number(result.headers.get('retry-after'));
            feedback(seconds > 0
              ? 'Too many sign-in attempts. Try again in about ' + Math.ceil(seconds / 60) + ' minute(s).'
              : 'Too many sign-in attempts. Please try again later.');
          } else if (result.ok) {
            const {user} = await result.json();
            if (!user?.username) throw new Error('Unexpected account response');
            showAccount(user, true);
            pulseShield();
          } else {
            feedback('Couldn’t sign in. Please try again.');
          }
        } catch {
          feedback('Couldn’t connect to the SENTINEL server. Please try again.');
        } finally {
          submitting = false;
          signInButton.textContent = 'Sign in';
          signInButton.disabled = false;
          byId('forgot').disabled = false;
        }
      });
      byId('forgot').addEventListener('click', () => show(recovery, 'Reset password'));
      byId('back').addEventListener('click', () => show(login, 'Sign in'));
      signOut.addEventListener('click', async () => {
        if (signOut.disabled) return;
        signOut.disabled = true;
        try {
          const result = await request('/api/auth/logout', {});
          if (!result.ok) throw new Error('Unable to sign out');
          byId('account-name').textContent = '';
          show(login, 'Sign in');
        } catch {
          feedback('Couldn’t sign out. Please try again.');
        } finally {
          signOut.disabled = false;
        }
      });
      content.addEventListener('input', () => { notice.textContent = ''; });
      if (location.protocol !== 'file:') {
        request('/api/auth/session')
          .then(async r => r.ok ? r.json() : null)
          .then(state => { if (!submitting && state?.authenticated && state.user?.username) showAccount(state.user, false); })
          .catch(() => {});  // No backend: leave the form visible; submit reports the connection error.
      }
      try { startIntro(); } catch { finishIntro(); }
    })();
