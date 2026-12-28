// A stand-in chat site built on real ProseMirror, the editor both supported sites use. Like them it
// sends from editor state (`view.state.doc`), never from the DOM: POST the text to /send (what the
// "network" would carry to the model), render the user turn and a canned reply that echoes the
// first placeholder it sees, streaming it one character at a time. It also has an
// edit-and-resend editor (a textarea with its own Save button) that AAM does not recognise.
import { baseKeymap, splitBlock } from 'prosemirror-commands';
import { keymap } from 'prosemirror-keymap';
import { schema } from 'prosemirror-schema-basic';
import { EditorState } from 'prosemirror-state';
import { EditorView } from 'prosemirror-view';

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const send = $<HTMLButtonElement>('send');
const thread = $('thread');

const text = () => view.state.doc.textBetween(0, view.state.doc.content.size, '\n');
const fresh = () =>
  EditorState.create({
    schema,
    plugins: [
      keymap({
        Enter: () => (submit(), true),
        'Mod-Enter': () => (submit(), true),
        'Shift-Enter': splitBlock,
      }),
      keymap(baseKeymap),
    ],
  });
const view: EditorView = new EditorView(
  { mount: $('composer') },
  {
    state: fresh(),
    dispatchTransaction(tr) {
      view.updateState(view.state.apply(tr));
      send.disabled = text().trim() === '';
    },
  },
);

async function post(body: string) {
  const user = document.createElement('div');
  user.className = 'turn user';
  user.textContent = body;
  thread.append(user);
  await fetch('/send', { method: 'POST', body });
  const reply = document.createElement('div');
  reply.className = 'turn assistant';
  const node = document.createTextNode('');
  reply.append(node);
  thread.append(reply);
  const ph = /[A-Z]+_\d+/.exec(body)?.[0] ?? 'nothing sensitive';
  for (const ch of `Understood. I will use ${ph} and keep it safe.`) {
    node.data += ch;
    await new Promise((r) => setTimeout(r, 4));
  }
}

function submit() {
  const body = text();
  if (body.trim() === '') return;
  view.updateState(fresh());
  send.disabled = true;
  void post(body);
}

$('form').addEventListener('submit', (e) => {
  e.preventDefault();
  submit();
});
$('edit-save').addEventListener('click', () => void post($<HTMLTextAreaElement>('edit').value));
