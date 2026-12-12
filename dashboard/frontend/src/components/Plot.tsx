import { useEffect, useRef } from 'react';
import type { Config, Data, Layout } from 'plotly.js';

export function Plot({data, layout, className = 'chart'}: {data: Data[]; layout?: Partial<Layout>; className?: string}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const element = ref.current;
    let disposed = false;
    type PlotApi = {newPlot(element: HTMLElement, data: Data[], layout?: Partial<Layout>, config?: Partial<Config>): Promise<void>; purge(element: HTMLElement): void};
    let plot: PlotApi | undefined;
    void import('plotly.js-basic-dist-min').then(module => {
      if (disposed || !element) return;
      plot = (module as unknown as {default: PlotApi}).default;
      const config: Partial<Config> = {displayModeBar: false, responsive: true, staticPlot: false};
      void plot.newPlot(element, data, {
        autosize: true, paper_bgcolor: 'transparent', plot_bgcolor: 'transparent',
        font: {family: 'IBM Plex Mono, monospace', color: '#9b9f90', size: 11},
        margin: {l: 44, r: 12, t: 16, b: 36}, xaxis: {gridcolor: '#35392f', zerolinecolor: '#35392f'},
        yaxis: {gridcolor: '#35392f', zerolinecolor: '#35392f'}, legend: {orientation: 'h', y: 1.15},
        ...layout,
      }, config);
    });
    return () => { disposed = true; if (plot && element) void plot.purge(element); };
  }, [data, layout]);
  return <div ref={ref} className={className} role="img" aria-label="Telemetry visualization" />;
}
