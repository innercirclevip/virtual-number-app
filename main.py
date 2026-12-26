# ... existing code ...
<body class="ambient-bg text-slate-100 h-screen w-full max-w-full flex flex-col overflow-x-hidden overflow-y-hidden">
# ... existing code ...
  <!-- Header -->
  <header class="border-b border-white/10 glass px-3 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-2 shrink-0 z-10 w-full min-w-0">
    <div class="flex items-center gap-2.5 min-w-0">
      <div class="w-9 h-9 rounded-2xl bg-gradient-to-br from-sky-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-sky-900/30 shrink-0">
        <svg class="w-4 h-4 text-white" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M8.625 12a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H8.25m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H12m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0h-.375M21 12c0 4.556-4.03 8.25-9 8.25a9.764 9.764 0 01-2.555-.337A5.972 5.972 0 015.41 20.97a5.969 5.969 0 01-.474-.065 4.48 4.48 0 00.978-2.025c.09-.457-.133-.901-.467-1.226C3.93 16.178 3 14.189 3 12c0-4.556 4.03-8.25 9-8.25s9 3.694 9 8.25z" />
        </svg>
      </div>
      <div class="min-w-0">
        <div class="flex items-center gap-1.5">
          <h1 class="text-sm font-bold text-white tracking-tight truncate">Virtual Number</h1>
          <span class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-[9px] font-semibold text-emerald-400 shrink-0">
            <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
            LIVE
          </span>
        </div>
        <p class="text-[11px] text-slate-400 font-medium truncate">+1 (202) 457-7154</p>
      </div>
    </div>
    <div class="flex items-center gap-1 bg-slate-950/60 p-1 rounded-2xl border border-white/10 overflow-x-auto max-w-full">
      <button id="tabInboxBtn" onclick="switchTab('inbox')" class="px-2.5 sm:px-3.5 py-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 text-white text-[11px] sm:text-xs font-semibold shadow-sm transition whitespace-nowrap">
        Messages
      </button>
      <button id="tabDialpadBtn" onclick="switchTab('dialpad')" class="px-2.5 sm:px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-[11px] sm:text-xs font-medium transition whitespace-nowrap">
        Dialpad
      </button>
      <button id="tabSettingsBtn" onclick="switchTab('settings')" class="px-2.5 sm:px-3.5 py-1.5 rounded-xl text-slate-300 hover:text-white text-[11px] sm:text-xs font-medium transition whitespace-nowrap">
        Settings
      </button>
      <button id="notifBellBtn" onclick="toggleNotifPanel()" class="relative px-2 py-1.5 rounded-xl text-sky-300 hover:bg-white/5 text-xs font-medium transition shrink-0" title="Notifications">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M14.857 17.082a23.848 23.848 0 005.454-1.31A8.967 8.967 0 0118 9.75v-.7V9A6 6 0 006 9v.75a8.967 8.967 0 01-2.312 6.022c1.733.64 3.56 1.085 5.455 1.31m5.714 0a24.255 24.255 0 01-5.714 0m5.714 0a3 3 0 11-5.714 0" />
        </svg>
        <span id="notifBadge" class="hidden absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-rose-500 text-[10px] font-bold text-white flex items-center justify-center">0</span>
      </button>
      <button onclick="lockApp()" class="px-2 py-1.5 rounded-xl text-amber-400 hover:bg-white/5 text-xs font-medium transition shrink-0" title="Lock App">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
        </svg>
      </button>
    </div>
  </header>
# ... existing code ...
    async function pollAllAlerts() {
      try {
        await loadMessages();
        await loadCalls();
        await checkPortalNotifications(false);

        if (allMessages.length) {
          const maxSms = Math.max(...allMessages.map((m) => m.id || 0));
          if (!notifInitialized) {
            allMessages.filter((m) => m.direction === "inbound").slice(0, 5).forEach((m) => {
              const time = new Date(m.received_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
              notifications.push({ title: `SMS from ${m.from_number}`, body: m.body || "", type: "sms", time });
            });
            renderNotifList();
          } else if (maxSms > lastSmsId) {
            allMessages.filter((m) => (m.id || 0) > lastSmsId && m.direction === "inbound").forEach((m) => {
              pushNotification(`New SMS from ${m.from_number}`, m.body || "", "sms");
            });
          }
          lastSmsId = Math.max(lastSmsId, maxSms);
        }

        if (allCalls.length) {
          const maxCall = Math.max(...allCalls.map((c) => c.id || 0));
          if (!notifInitialized) {
            allCalls.filter((c) => c.direction === "inbound").slice(0, 5).forEach((c) => {
              const time = new Date(c.started_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
              notifications.push({ title: `Call from ${c.from_number}`, body: `Status: ${c.status}`, type: "call", time });
            });
            renderNotifList();
          } else if (maxCall > lastCallId) {
            allCalls.filter((c) => (c.id || 0) > lastCallId && c.direction === "inbound").forEach((c) => {
              pushNotification(`Incoming Call`, `${c.from_number} (${c.status})`, "call");
            });
          }
          lastCallId = Math.max(lastCallId, maxCall);
        }
        notifInitialized = true;
      } catch (e) {}
    }
# ... existing code ...