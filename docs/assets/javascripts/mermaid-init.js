const renderMermaid = () => {
  if (!window.mermaid) {
    return;
  }

  mermaid.initialize({
    startOnLoad: false,
    securityLevel: "loose",
    theme: "base",
    themeVariables: {
      darkMode: true,
      primaryColor: "#0b1220",
      primaryBorderColor: "#3b82f6",
      primaryTextColor: "#e5eefb",
      secondaryColor: "#111827",
      tertiaryColor: "#0f172a",
      lineColor: "#60a5fa",
      textColor: "#dbeafe",
      fontFamily: "JetBrains Mono",
    },
  });

  document.querySelectorAll("pre.mermaid").forEach((block, index) => {
    const source = block.textContent || "";
    const container = document.createElement("div");
    container.className = "mermaid";
    container.id = `mermaid-${index}-${Date.now()}`;
    container.textContent = source;
    block.replaceWith(container);
  });

  mermaid.run({ querySelector: ".mermaid" });
};

if (window.document$) {
  window.document$.subscribe(renderMermaid);
} else {
  document.addEventListener("DOMContentLoaded", renderMermaid);
}
