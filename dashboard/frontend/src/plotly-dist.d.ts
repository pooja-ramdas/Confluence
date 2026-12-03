declare module 'plotly.js-basic-dist-min' {
  import type { Config, Data, Layout } from 'plotly.js';
  const Plotly: {
    newPlot(element: HTMLElement, data: Data[], layout?: Partial<Layout>, config?: Partial<Config>): Promise<void>;
    purge(element: HTMLElement): void;
  };
  export default Plotly;
}
