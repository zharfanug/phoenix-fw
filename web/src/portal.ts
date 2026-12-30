import { mount } from "svelte";
import "./app.css";
import Portal from "./Portal.svelte";

mount(Portal, { target: document.getElementById("app")! });
