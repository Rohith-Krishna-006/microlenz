/**
 * Shared charting entry point: ECharts 5.6 with ECharts-GL (3D charts) registered.
 * Apps render charts with <ReactECharts option={...} /> from this package.
 */
import * as echarts from 'echarts';
import 'echarts-gl';
import ReactEChartsCore from 'echarts-for-react/lib/core';
import ReactECharts from 'echarts-for-react';

export { echarts, ReactECharts, ReactEChartsCore };
export type { EChartsOption } from 'echarts';
