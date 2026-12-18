<script lang="ts">
  import { Button } from '@immich/ui';
  import { onMount } from 'svelte';
  import { fade } from 'svelte/transition';

  type Kind = 'media' | 'config';
  type Source = { id: string; name: string; path: string; status: string; count: number };
  type Status = { media: string; config: string; result: string; generation: string; sources: Source[] };
  const labels = { media: 'Photos and videos', config: 'Renshi profile' };
  const kinds: Kind[] = ['media', 'config'];
  const results: Record<string, string> = {
    moved: 'Move complete. Renshi is running again.',
    retained: 'Move complete. Some files remain in the previous location.',
    failed: 'Move failed. Check free space and folder permissions. The original files were kept.',
    interrupted: 'The move was interrupted. Check both folders before retrying.',
  };
  let folders = $state<Status>();
  let message = $state('');
  let busy = $state(false);
  let proof = '';
  let closed = false;

  async function request(kind?: Kind, action = kind ? 'move' : 'status', id?: string): Promise<Status> {
    const response = await fetch('/api/auth/renshi/folders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proof, action, kind, id }),
    });
    if (!response.ok) throw response.status;
    return response.json();
  }

  onMount(() => {
    void (async () => {
      try {
        proof = JSON.parse(sessionStorage.getItem('renshi.folders') ?? '{}').proof;
        if (!proof) throw new Error();
        folders = await request();
        message = results[folders.result] ?? '';
      } catch {
        message = 'Choose Open Immich in the Windows tray to manage local folders.';
      }
    })();
    const timer = setInterval(async () => {
      if (busy || !folders || document.hidden) return;
      try {
        const next = await request();
        if (!busy && !closed) folders = next;
      } catch { /* Reconnect after the local worker restarts. */ }
    }, 8000);
    return () => { closed = true; clearInterval(timer); };
  });

  async function external(id?: string) {
    if (busy) return;
    busy = true;
    message = id ? 'Requesting scan…' : 'Choose a photo folder in Windows.';
    try {
      const { result } = await request(undefined, id ? 'scan' : 'attach', id);
      folders = await request();
      message = result === 'cancelled' ? '' : 'Scan requested. Your originals stay in place.';
    } catch {
      message = 'Could not open this folder. Choose a writable folder outside the profile and existing libraries.';
    } finally { busy = false; }
  }

  async function move(kind: Kind) {
    if (busy || !folders) return;
    busy = true;
    message = 'Choose an empty private folder in Windows, then confirm the move.';
    try {
      const { result } = await request(kind);
      if (result === 'cancelled') {
        message = 'Cancelled. Your files stayed in place.';
        return;
      }
      message = 'Moving and verifying files. Sync is paused until Renshi restarts. Keep Tsunagi running.';
      while (!closed) {
        await new Promise((resolve) => setTimeout(resolve, 2000));
        if (closed) return;
        try {
          const next = await request();
          if (next.generation !== folders.generation) {
            folders = next;
            message = results[next.result] ?? 'Check the current folders below.';
            return;
          }
        } catch (error) {
          if (error === 401 || error === 403) throw error;
          // The local API is offline while the tray transfers and verifies files.
        }
      }
    } catch (error) {
      message = error === 409
        ? 'Choose an empty local folder outside the current profile and media folders.'
        : 'Reopen Immich from the Windows tray to check the current folders.';
    } finally {
      busy = false;
    }
  }

  async function copy(path: string) {
    try {
      await navigator.clipboard.writeText(path);
      message = 'Path copied.';
    } catch {
      message = 'Clipboard unavailable. Select the path to copy it.';
    }
  }
</script>

<section class="my-4">
  <div in:fade={{ duration: 300 }} class="flex flex-col gap-5 sm:ms-8">
    <div>
      <h3 class="font-medium">Pair a device</h3>
      <p class="text-sm opacity-80">Open Tsunagi in the system tray and choose Renshi → Pair device.</p>
    </div>
    {#if folders}
      {#each kinds as kind (kind)}
        {@const path = folders[kind]}
        <div class="flex flex-col gap-2">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h3 class="font-medium">{labels[kind]}</h3>
            <div class="flex items-center gap-3">
              <button type="button" class="text-sm text-primary hover:underline" disabled={busy} onclick={() => copy(path)}>Copy path</button>
              <Button shape="round" size="small" disabled={busy} onclick={() => move(kind)}>Change folder</Button>
            </div>
          </div>
          <p class="select-text break-all rounded-lg bg-current/5 px-3 py-2 text-sm" dir="ltr">{path}</p>
          {#if kind === 'media'}
            <p class="text-sm opacity-80">Includes originals, previews and processed videos. New uploads follow this folder.</p>
          {:else}
            <p class="text-sm opacity-80">Includes private keys, models and any media still inside the profile.</p>
          {/if}
        </div>
      {/each}
      <div class="flex flex-col gap-2">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h3 class="font-medium">External libraries</h3>
          <Button shape="round" size="small" disabled={busy} onclick={() => external()}>Add external folder</Button>
        </div>
        <p class="text-sm opacity-80">Keep originals in place. Each folder gets a .renshi index. Small previews stay available offline.</p>
        {#each folders.sources ?? [] as source (source.id)}
          <div class="rounded-lg bg-current/5 px-3 py-2">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="break-all font-medium">{source.name}</span>
              <span class="text-sm">{source.count.toLocaleString()} · {source.status}</span>
              <button type="button" class="text-sm text-primary hover:underline disabled:opacity-50"
                disabled={busy || source.status === 'Indexing' || source.status === 'Offline'}
                onclick={() => external(source.id)}>Scan</button>
            </div>
            <p class="break-all text-sm opacity-80" dir="ltr">{source.path}</p>
          </div>
        {/each}
      </div>
    {/if}
    {#if message}<p role="status" class="text-sm font-medium">{message}</p>{/if}
  </div>
</section>
