import './app.css';
import '@xterm/xterm/css/xterm.css';
import { mount } from 'svelte';
import App from './App.svelte';
import { isTauri } from '@tauri-apps/api/core';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';

const target = document.getElementById('app');

if (!target) {
  throw new Error('Target root element #app not found in document');
}

const localTerminal = isTauri() && getCurrentWebviewWindow().label.startsWith('local-terminal-');
const app = localTerminal
  ? import('./components/LocalTerminal.svelte').then(({ default: LocalTerminal }) => {
      return mount(LocalTerminal, { target });
    })
  : mount(App, { target });

export default app;
