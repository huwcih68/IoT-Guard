import { useState } from 'react'
import { BrainCircuit, Play, Square, FileCheck, Download, Undo2, FileUp } from 'lucide-react'
import { useWorkspace } from '@/services/workspace'
import { useT } from '@/stores/ui'
import { bytes, pct, count, date } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Heading, Badge, Panel, Facts, Modal, Blank } from '@/components/ui/shared'
import { Grid } from '@/components/tables/Grid'
import { Ranking } from '@/components/shared/Ranking'
import type { Model } from '@/types'
const numeric = (n?: number | null) =>
  n == null ? '—' : n.toLocaleString('en-US', { maximumSignificantDigits: 5 })
const supported = (id: string): id is 'random_forest' | 'autoencoder' =>
  id === 'random_forest' || id === 'autoencoder'
function OfflineModels() {
  const {
      data: { offline, models, sensor },
      run,
      busy,
      requiresDesktop,
    } = useWorkspace(),
    t = useT()
  const blocked = !!requiresDesktop || busy || sensor.training === 'Running'
  const valid = models.filter((m) => supported(m.id))
  const [id, select] = useState('')
  const chosen = valid.find((m) => m.id === id) ?? valid[0]
  const active = offline?.active
  const explanation = t(
    'Scoring requires an imported Zeek conn.log with IP byte counts, packet counts, timestamp, duration and connection state. Each row below represents one origin and time window. A model score does not estimate attack probability.',
    'Để chấm điểm, hãy nhập conn.log của Zeek có số byte IP, số gói, thời điểm, thời lượng và trạng thái kết nối. Mỗi hàng biểu thị một nguồn trong một cửa sổ thời gian. Điểm mô hình không phải xác suất bị tấn công.',
  )
  return (
    <>
      <Panel
        title={t('Offline inference', 'Suy luận ngoại tuyến')}
        aside={
          <Badge tone={active ? 'normal' : ''}>{active ?? t('No active model', 'Chưa kích hoạt')}</Badge>
        }
      >
        <div className="pad stack">
          <div className="flex flex-wrap gap-2">
            <select
              aria-label={t('Offline model', 'Mô hình ngoại tuyến')}
              disabled={blocked || !chosen}
              value={chosen?.id ?? ''}
              onChange={(e) => select(e.target.value)}
            >
              {!chosen && (
                <option value="">{t('No compatible model', 'Không có mô hình tương thích')}</option>
              )}
              {valid.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.id}
                </option>
              ))}
            </select>
            <Button
              disabled={blocked || !chosen}
              onClick={() => {
                if (chosen && supported(chosen.id)) void run({ op: 'activate', model: chosen.id })
              }}
            >
              {chosen && active === chosen.id
                ? t('Revalidate selection', 'Kiểm chứng lại lựa chọn')
                : t('Activate offline', 'Kích hoạt ngoại tuyến')}
            </Button>
            <Button
              title={offline?.previous ?? t('No previous model', 'Không có mô hình trước đó')}
              disabled={blocked || !offline?.previous}
              onClick={() => run({ op: 'rollback' })}
            >
              <Undo2 />
              {t('Rollback', 'Khôi phục')}
            </Button>
            <Button
              title={t(
                'Verify an approved numeric JSON artifact',
                'Xác minh tệp mô hình số JSON được phê duyệt',
              )}
              disabled={blocked || !chosen}
              onClick={() => run({ op: 'import_model' })}
            >
              <FileUp />
              {t('Import model', 'Nhập mô hình')}
            </Button>
            <Button
              variant="default"
              disabled={blocked || !active || !offline?.compatible}
              title={explanation}
              onClick={() => run({ op: 'score' })}
            >
              {t('Score session', 'Chấm điểm phiên')}
            </Button>
          </div>
          <p>{explanation}</p>
          <small>
            {t(
              'Only registry-approved Random Forest and autoencoder JSON files can be verified. Other models remain available for evaluation only. Live inference is disabled.',
              'Chỉ xác minh tệp JSON Random Forest và autoencoder khớp với danh mục. Các mô hình khác chỉ dùng để đánh giá. Suy luận trực tiếp bị tắt.',
            )}
          </small>
        </div>
      </Panel>
      {!!offline?.predictions?.length && (
        <Grid
          data={offline.predictions}
          cols={[
            [t('Origin', 'Nguồn'), (p) => p.origin],
            ['Time', (p) => p.ts, (p) => date(p.ts)],
            ['Connections', (p) => p.connections],
            [t('Model', 'Mô hình'), (p) => p.model],
            [t('Score', 'Điểm'), (p) => p.score, (p) => numeric(p.score)],
            ['Threshold', (p) => p.threshold, (p) => numeric(p.threshold)],
            [
              t('Flagged', 'Gắn cờ'),
              (p) => String(p.flagged),
              (p) => (
                <Badge tone={p.flagged ? 'medium' : ''}>
                  {p.flagged ? t('Yes', 'Có') : t('No', 'Không')}
                </Badge>
              ),
            ],
          ]}
        />
      )}
    </>
  )
}
export function AI() {
  const { data, run, busy, requiresDesktop, save } = useWorkspace(),
    t = useT(),
    [selected, select] = useState<Model | null>(null)
  const sensor = data.sensor,
    training = sensor.training === 'Running',
    models = data.models
  const blocked = !!requiresDesktop || busy
  return (
    <div className="stack">
      <Heading title={t('AI Center', 'Trung tâm AI')}>
        <Button disabled={blocked || training} title={requiresDesktop} onClick={() => run({ op: 'verify' })}>
          <FileCheck />
          {t('Check datasets', 'Kiểm tra dữ liệu')}
        </Button>
        <Button
          disabled={blocked}
          title={requiresDesktop}
          variant={training ? 'destructive' : 'default'}
          onClick={() => run({ op: training ? 'cancel_train' : 'train' })}
        >
          {training ? (
            <>
              <Square />
              {t('Stop job', 'Dừng tác vụ')}
            </>
          ) : (
            <>
              <Play />
              {t('Train models', 'Huấn luyện mô hình')}
            </>
          )}
        </Button>
      </Heading>
      <Panel
        title={
          <>
            <BrainCircuit />
            {t('Model status', 'Trạng thái mô hình')}
          </>
        }
        aside={
          <Badge tone="info">{models.length ? t('Offline only', 'Chỉ ngoại tuyến') : 'Untrained'}</Badge>
        }
      >
        <Facts
          data={{
            Training: sensor.training,
            Validation: sensor.validation || '—',
            'Registered models': models.length,
            ...(sensor.job_progress ? { [t('Progress', 'Tiến độ')]: sensor.job_progress } : {}),
          }}
        />
        <div className="pad stack">
          {requiresDesktop && <p>{requiresDesktop}</p>}
          <div className="flex flex-wrap gap-2">
            <Button
              title={requiresDesktop}
              disabled={blocked || !models.length || training}
              onClick={() => run({ op: 'validate' })}
            >
              {t('Validate inference', 'Kiểm chứng suy luận')}
            </Button>
            <Button
              disabled={!models.length || busy}
              onClick={() => save('json', JSON.stringify(models, null, 2))}
            >
              <Download />
              {t('Evaluation report', 'Báo cáo đánh giá')}
            </Button>
          </div>
        </div>
      </Panel>
      {models.length ? (
        <>
          <h2>{t('Model comparison', 'So sánh mô hình')}</h2>
          <Grid
            data={models}
            open={select}
            cols={[
              [t('Model', 'Mô hình'), (m) => m.id],
              ['Version', (m) => m.version],
              ['Status', (m) => m.status],
              ['Dataset', (m) => m.dataset],
              ['Accuracy', (m) => m.metrics.accuracy, (m) => pct(m.metrics.accuracy)],
              ['Precision', (m) => m.metrics.precision, (m) => pct(m.metrics.precision)],
              ['Recall', (m) => m.metrics.recall, (m) => pct(m.metrics.recall)],
              ['F1', (m) => m.metrics.f1, (m) => pct(m.metrics.f1)],
              ['FPR', (m) => m.metrics.fpr, (m) => pct(m.metrics.fpr)],
              ['Latency (µs)', (m) => m.metrics.inference_us, (m) => numeric(m.metrics.inference_us)],
              ['Features', (m) => m.features.length],
              ['Trained', (m) => m.trained_at],
            ]}
          />
        </>
      ) : (
        <Blank>{t('No trained models in this workspace.', 'Chưa có mô hình đã huấn luyện.')}</Blank>
      )}
      <OfflineModels />
      {!!data.datasets?.length && (
        <Panel title={t('Dataset availability', 'Tình trạng bộ dữ liệu')}>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t('Dataset', 'Bộ dữ liệu')}</th>
                  <th>{t('Raw files', 'Tệp nguồn')}</th>
                  <th>{t('Processed files', 'Tệp đã xử lý')}</th>
                </tr>
              </thead>
              <tbody>
                {data.datasets.map((d) => (
                  <tr key={d.name}>
                    <td>{d.name}</td>
                    {[d.raw, d.processed].map((available, index) => (
                      <td key={index}>
                        <Badge tone={available ? 'normal' : ''}>
                          {available ? t('Available', 'Có sẵn') : t('Missing', 'Chưa có')}
                        </Badge>
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
      {!!data.history?.length && (
        <>
          <h2>{t('Training history', 'Lịch sử huấn luyện')}</h2>
          <Grid
            data={data.history}
            cols={[
              [t('Job', 'Tác vụ'), (r) => r.job],
              ['Start', (r) => r.started, (r) => date(r.started)],
              ['Status', (r) => r.status],
            ]}
          />
        </>
      )}
      {selected && (
        <Modal drawer title={selected.id} close={() => select(null)}>
          <Facts
            data={{
              Dataset: selected.dataset,
              Version: selected.version,
              Status: selected.status,
              Trained: selected.trained_at,
              'Training time (s)': numeric(selected.training_seconds),
              Size: bytes(selected.size_bytes),
              Threshold: numeric(selected.threshold),
              'SHA-256': selected.sha256,
              Features: selected.features.join(', '),
            }}
          />
          {selected.metrics.confusion_matrix && (
            <Panel title={t('Confusion matrix', 'Ma trận nhầm lẫn')}>
              <div className="table-scroll">
                <table>
                  <tbody>
                    {selected.metrics.confusion_matrix.map((row, i) => (
                      <tr key={i}>
                        {row.map((n, j) => (
                          <td key={j}>{count(n)}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}
          {Object.keys(selected.importance ?? {}).length > 0 && (
            <Panel title={t('Feature importance', 'Tầm quan trọng của đặc trưng')}>
              <Ranking rows={Object.entries(selected.importance).sort((a, b) => b[1] - a[1])} format={pct} />
            </Panel>
          )}
        </Modal>
      )}
    </div>
  )
}
